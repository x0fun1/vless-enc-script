use crate::{
    config::{Config, Limits},
    record::{RECORD_PAYLOAD, Reader, Writer},
};
use anyhow::{Context, Result, bail, ensure};
use socket2::{SockRef, TcpKeepalive};
use std::{
    borrow::Cow,
    cell::RefCell,
    fmt,
    future::{Future, poll_fn},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicU64, Ordering},
    task::{Poll, ready},
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, ReadBuf},
    net::{TcpStream, UdpSocket, lookup_host},
    time::{Instant, sleep, sleep_until, timeout, timeout_at},
};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    Address(SocketAddr),
    Domain(String, u16),
}

impl Target {
    // VLESS and Mux share the same address encoding. Mux metadata can
    // include more fields after the address, so consume just its prefix.
    pub fn parse(port: u16, kind: u8, bytes: &[u8]) -> Result<Self> {
        ensure!(port != 0, "invalid destination port");
        let ip = match kind {
            1 => IpAddr::V4(Ipv4Addr::from(
                *bytes.first_chunk().context("short IPv4 address")?,
            )),
            3 => IpAddr::V6(Ipv6Addr::from(
                *bytes.first_chunk().context("short IPv6 address")?,
            )),
            2 => {
                let (&len, bytes) = bytes.split_first().context("missing domain length")?;
                let name = bytes.get(..len as usize).context("short domain")?;
                ensure!(len != 0 && !name.contains(&0), "invalid destination domain");
                let host = std::str::from_utf8(name).context("invalid destination domain")?;
                match host.parse() {
                    Ok(ip) => ip,
                    Err(_) => return Ok(Self::Domain(host.to_owned(), port)),
                }
            }
            _ => bail!("invalid address type"),
        };
        Ok(Self::Address(SocketAddr::new(ip, port)))
    }
}

impl fmt::Display for Target {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Address(addr) => addr.fmt(formatter),
            Self::Domain(host, port) => write!(formatter, "{host}:{port}"),
        }
    }
}

pub struct Request {
    pub command: u8,
    pub target: Option<Target>,
    pub user_id: [u8; 16],
}

fn read_varint(bytes: &[u8], position: &mut usize) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..70).step_by(7) {
        ensure!(*position < bytes.len(), "truncated VLESS addons varint");
        let byte = bytes[*position];
        *position += 1;
        ensure!(shift < 63 || byte <= 1, "overflow in VLESS addons varint");
        value |= ((byte & 0x7f) as u64).checked_shl(shift).unwrap_or(0);
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    bail!("overlong VLESS addons varint")
}

fn parse_addons(bytes: &[u8]) -> Result<&str> {
    let mut flow = "";
    let mut position = 0;
    while position < bytes.len() {
        let key = read_varint(bytes, &mut position)?;
        let field = key >> 3;
        let wire = key & 7;
        ensure!(field != 0, "invalid VLESS addons protobuf field");
        match wire {
            0 => {
                read_varint(bytes, &mut position)?;
            }
            1 => {
                ensure!(
                    bytes.len() - position >= 8,
                    "truncated VLESS addons fixed64 field"
                );
                position += 8;
            }
            2 => {
                let length = usize::try_from(read_varint(bytes, &mut position)?)?;
                ensure!(
                    length <= bytes.len() - position,
                    "truncated VLESS addons bytes field"
                );
                if field == 1 {
                    flow = std::str::from_utf8(&bytes[position..position + length])
                        .context("VLESS flow must be UTF-8")?;
                }
                position += length;
            }
            5 => {
                ensure!(
                    bytes.len() - position >= 4,
                    "truncated VLESS addons fixed32 field"
                );
                position += 4;
            }
            _ => bail!("unsupported VLESS addons protobuf wire type {wire}"),
        }
    }
    Ok(flow)
}

async fn read_target(reader: &mut Reader) -> Result<Target> {
    let port = reader.u16().await.context("failed to read request port")?;
    let kind = reader
        .byte()
        .await
        .context("failed to read request address type")?;
    let mut bytes = [0; 256];
    let (range, context) = match kind {
        1 => (0..4, "failed to read request IPv4 address"),
        2 => {
            bytes[0] = reader
                .byte()
                .await
                .context("failed to read request domain length")?;
            (1..1 + bytes[0] as usize, "failed to read request domain")
        }
        3 => (0..16, "failed to read request IPv6 address"),
        _ => bail!("invalid request address type"),
    };
    let end = range.end;
    reader
        .read_exact(&mut bytes[range])
        .await
        .context(context)?;
    Target::parse(port, kind, &bytes[..end])
}

pub async fn request(reader: &mut Reader, config: &Config) -> Result<Request> {
    ensure!(
        reader
            .byte()
            .await
            .context("failed to read request version")?
            == 0,
        "invalid request version"
    );
    let mut uuid = [0; 16];
    reader
        .read_exact(&mut uuid)
        .await
        .context("failed to read request user id")?;
    let user_id = config
        .users
        .iter()
        .find(|id| bool::from(uuid.ct_eq(id.as_bytes())))
        .map(|id| *id.as_bytes())
        .context("invalid request user id (invalid VLESS user)")?;
    let addons_len = reader
        .byte()
        .await
        .context("failed to read request header addons length")? as usize;
    let mut addons = vec![0; addons_len];
    reader
        .read_exact(&mut addons)
        .await
        .context("failed to read request header addons")?;
    let flow = parse_addons(&addons).context("failed to decode request header addons")?;
    let command = reader
        .byte()
        .await
        .context("failed to read request command")?;
    ensure!((1..=3).contains(&command), "unsupported VLESS command");
    if config.vision {
        ensure!(
            flow == "xtls-rprx-vision",
            "this user must use xtls-rprx-vision flow"
        );
        ensure!(command != 2, "XTLS Vision does not support direct UDP");
    } else {
        ensure!(flow.is_empty(), "VLESS flow is not enabled on this node");
    }
    let target = if command == 3 {
        None
    } else {
        Some(
            read_target(reader)
                .await
                .context("failed to read request address")?,
        )
    };
    Ok(Request {
        command,
        target,
        user_id,
    })
}

pub fn configure_tcp(socket: &TcpStream, limits: &Limits) -> Result<()> {
    socket.set_nodelay(true)?;
    let keepalive = TcpKeepalive::new()
        .with_time(Duration::from_secs(limits.keepalive_idle_secs))
        .with_interval(Duration::from_secs(limits.keepalive_interval_secs));
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
    let keepalive = keepalive.with_retries(limits.keepalive_retries);
    SockRef::from(socket).set_tcp_keepalive(&keepalive)?;
    Ok(())
}

pub async fn resolve<'a>(target: &'a Target, limits: &Limits) -> Result<Cow<'a, [SocketAddr]>> {
    let (host, port) = match target {
        Target::Address(addr) => {
            ensure!(
                limits.allow_private_destinations || !crate::destination::private_ip(addr.ip()),
                "private destination blocked"
            );
            return Ok(Cow::Borrowed(std::slice::from_ref(addr)));
        }
        Target::Domain(host, port) => (host.as_str(), *port),
    };
    ensure!(
        limits.allow_private_destinations || !crate::destination::private_domain(host),
        "private destination domain blocked"
    );
    let addresses = timeout(
        Duration::from_secs(limits.connect_timeout_secs),
        lookup_host((host, port)),
    )
    .await
    .context("DNS lookup timeout")?
    .with_context(|| format!("failed to get IP address for domain {host}"))?;
    let mut addresses = addresses.take(64).peekable();
    ensure!(addresses.peek().is_some(), "DNS returned no addresses");
    // Non-adjacent duplicates must not occupy both concurrent dial slots.
    let mut unique = Vec::new();
    for address in addresses {
        if (limits.allow_private_destinations || !crate::destination::private_ip(address.ip()))
            && !unique.contains(&address)
        {
            unique.push(address);
        }
    }
    ensure!(
        !unique.is_empty(),
        "private destination blocked (all DNS results)"
    );
    Ok(Cow::Owned(unique))
}

async fn staggered_connect<T>(
    primary: impl Future<Output = io::Result<T>>,
    fallback: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::pin!(primary, fallback);
    tokio::select! {
        biased;
        result = &mut primary => return match result {
            Ok(socket) => Ok(socket),
            Err(_) => fallback.await,
        },
        _ = sleep(Duration::from_millis(250)) => {},
    }
    tokio::select! {
        biased;
        result = &mut primary => match result {
            Ok(socket) => Ok(socket),
            Err(_) => fallback.await,
        },
        result = &mut fallback => match result {
            Ok(socket) => Ok(socket),
            Err(_) => primary.await,
        },
    }
}

async fn retry_tcp_connect<T, F>(mut dial: impl FnMut() -> F) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    for delay_ms in [50, 200] {
        match dial().await {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::ConnectionAborted
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::HostUnreachable
                        | io::ErrorKind::NetworkUnreachable
                ) =>
            {
                sleep(Duration::from_millis(delay_ms)).await;
            }
            result => return result,
        }
    }
    dial().await
}

fn candidate_budget(remaining: Duration) -> Duration {
    (remaining / 2).min(Duration::from_secs(2))
}

// The caller enforces one deadline across all attempts. Leave room for
// another IP in this sequence when a SYN gets no reply.
pub(crate) async fn connect_candidates<T, F: Future<Output = io::Result<T>>>(
    addresses: impl Iterator<Item = SocketAddr>,
    deadline: Instant,
    mut connect: impl FnMut(SocketAddr) -> F,
) -> io::Result<T> {
    let mut addresses = addresses.peekable();
    while let Some(address) = addresses.next() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        if addresses.peek().is_none() {
            return connect(address).await;
        }
        if let Ok(Ok(socket)) = timeout(candidate_budget(remaining), connect(address)).await {
            return Ok(socket);
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

async fn dial_tcp<T, F: Future<Output = io::Result<T>>>(
    addresses: &[SocketAddr],
    deadline: Instant,
    connect: impl Fn(SocketAddr) -> F,
) -> io::Result<T> {
    let Some((&first, rest)) = addresses.split_first() else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    if rest.is_empty() {
        return connect(first).await;
    }
    let ipv4 = first.is_ipv4();
    if rest.iter().all(|a| a.is_ipv4() == ipv4) {
        // Use the otherwise idle second slot for the next CDN address.
        // Keep the original SYN alive for its normal retransmission window.
        let budget = candidate_budget(deadline.saturating_duration_since(Instant::now()));
        return staggered_connect(
            async { timeout(budget, connect(first)).await? },
            connect_candidates(rest.iter().copied(), deadline, &connect),
        )
        .await;
    }
    let family = |v4| {
        connect_candidates(
            addresses.iter().copied().filter(move |a| a.is_ipv4() == v4),
            deadline,
            &connect,
        )
    };
    staggered_connect(family(ipv4), family(!ipv4)).await
}

pub async fn connect_tcp(
    target: &Target,
    limits: &Limits,
    log_connection: Option<u64>,
    mux_stream: Option<u16>,
) -> Result<TcpStream> {
    let started = Instant::now();
    let addresses = resolve(target, limits)
        .await
        .with_context(|| format!("proxy/freedom: failed to open connection to tcp:{target}"))?;
    let resolved = Instant::now();
    let deadline = resolved + Duration::from_secs(limits.connect_timeout_secs);
    let attempts = std::sync::atomic::AtomicUsize::new(0);
    let dial = || {
        dial_tcp(&addresses, deadline, |address| {
            if log_connection.is_some() {
                attempts.fetch_add(1, Ordering::Relaxed);
            }
            TcpStream::connect(address)
        })
    };
    let result = timeout_at(deadline, retry_tcp_connect(dial))
        .await
        .context("TCP connect timeout")
        .and_then(|result| result.context("TCP connect failed"));
    if let Some(id) = log_connection {
        let stream = mux_stream
            .map(|s| format!(" mux_stream={s}"))
            .unwrap_or_default();
        eprintln!(
            "connection={id}{stream} destination={} dns_ms={} candidates={} tcp_dials={} connect_ms={} connected={}",
            target.to_string().escape_debug(),
            (resolved - started).as_millis(),
            addresses.len(),
            attempts.into_inner(),
            resolved.elapsed().as_millis(),
            result.is_ok()
        );
    }
    let socket = result
        .with_context(|| format!("proxy/freedom: failed to open connection to tcp:{target}"))?;
    configure_tcp(&socket, limits).context("configure destination TCP")?;
    Ok(socket)
}

pub struct Activity {
    epoch: Instant,
    last: AtomicU64,
}
impl Activity {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            last: AtomicU64::new(0),
        }
    }
    pub fn touch(&self) {
        self.last
            .fetch_max(self.epoch.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
    pub(crate) fn last_forwarded_at(&self) -> Instant {
        self.epoch + Duration::from_millis(self.last.load(Ordering::Relaxed))
    }
    async fn wait_idle_since(&self, duration: Duration, not_before: Instant) {
        loop {
            let deadline = self.last_forwarded_at().max(not_before) + duration;
            if Instant::now() >= deadline {
                return;
            }
            sleep_until(deadline).await;
        }
    }
    pub async fn idle(&self, seconds: u64) -> Result<()> {
        self.wait_idle_since(Duration::from_secs(seconds), self.epoch)
            .await;
        bail!("application idle timeout ({seconds}s)");
    }
    pub async fn drain_after_eof(
        &self,
        transfer: impl Future<Output = Result<()>>,
        seconds: u64,
        direction: &str,
    ) -> Result<()> {
        // Start a fresh idle window at EOF; forwarding in the remaining
        // direction extends it. Do not truncate a busy transfer after FIN.
        let eof_at = Instant::now();
        tokio::select! {
            biased;
            result = transfer => result,
            () = self.wait_idle_since(Duration::from_secs(seconds), eof_at) => {
                bail!("{direction} half-close idle timeout ({seconds}s without forwarding)")
            }
        }
    }
}

pub(crate) async fn start_forwarding(writer: &mut Writer, limits: &Limits) -> Result<Activity> {
    timeout(
        Duration::from_secs(limits.idle_timeout_secs),
        writer.write_response_header(),
    )
    .await
    .context("proxy/vless/inbound: response header write timeout")?
    .context("proxy/vless/inbound: failed to encode response header")?;
    Ok(Activity::new())
}

pub async fn tcp(
    mut reader: Reader,
    mut writer: Writer,
    target: Target,
    limits: &Limits,
    log_connection: Option<u64>,
) -> Result<()> {
    let mut socket = connect_tcp(&target, limits, log_connection, None).await?;
    let mut first_reply = log_connection.map(|id| (id, Instant::now()));
    let activity = start_forwarding(&mut writer, limits).await?;
    let (mut read, mut write) = socket.split();
    let up = async {
        let result: Result<()> = async {
            loop {
                let chunk = reader
                    .read_chunk(usize::MAX)
                    .await
                    .context("read from client")?;
                if chunk.is_empty() {
                    write
                        .shutdown()
                        .await
                        .context("half-close destination write")?;
                    return Ok(());
                }
                write
                    .write_all(chunk)
                    .await
                    .context("write to destination")?;
                activity.touch();
            }
        }
        .await;
        result.context("proxy/freedom: failed to process request")
    };
    let down = async {
        let result: Result<()> = async {
            let mut buffer = Zeroizing::new(vec![0; 2048]);
            loop {
                let n = read.read(&mut buffer).await.with_context(|| {
                    let idle = activity.last_forwarded_at().elapsed();
                    format!("read from destination (idle_ms={})", idle.as_millis())
                })?;
                if n == 0 {
                    writer.shutdown().await.context("half-close client write")?;
                    return Ok(());
                }
                if let Some((id, start)) = first_reply.take() {
                    eprintln!(
                        "connection={id} first_downlink_ms={}",
                        start.elapsed().as_millis()
                    );
                }
                writer
                    .write_all(&buffer[..n])
                    .await
                    .context("write to client")?;
                activity.touch();
                // Small streams keep 2 KiB. Bulk writes still batch up to four records.
                if n == buffer.len() && buffer.len() < 4 * RECORD_PAYLOAD {
                    let capacity = (buffer.len() * 2).max(RECORD_PAYLOAD);
                    buffer.resize(capacity, 0);
                }
            }
        }
        .await;
        result.context("proxy/freedom: failed to process response")
    };
    tokio::pin!(up, down);
    let grace = limits.half_close_timeout_secs;
    tokio::select! {
        r = &mut up => { r?; activity.drain_after_eof(&mut down, grace, "downlink").await?; },
        r = &mut down => { r?; activity.drain_after_eof(&mut up, grace, "uplink").await?; },
        r = activity.idle(limits.idle_timeout_secs) => { r?; },
    }
    Ok(())
}

// A full-size UDP receive buffer per worker, allocated on first use. Only
// the completed datagram can escape the poll, never the borrow or its bytes.
pub async fn recv_datagram<T>(
    socket: &UdpSocket,
    mut handle: impl FnMut(SocketAddr, &[u8]) -> T,
) -> io::Result<T> {
    thread_local! {
        static PACKET: RefCell<Vec<u8>> = RefCell::new(vec![0; 65536]);
    }
    poll_fn(|cx| {
        ready!(socket.poll_recv_ready(cx))?;
        PACKET.with_borrow_mut(|bytes| {
            let mut buffer = ReadBuf::new(bytes);
            let source = ready!(socket.poll_recv_from(cx, &mut buffer))?;
            let result = handle(source, buffer.filled());
            buffer.filled_mut().zeroize();
            Poll::Ready(Ok(result))
        })
    })
    .await
}

pub async fn udp(
    mut reader: Reader,
    mut writer: Writer,
    target: Target,
    limits: &Limits,
) -> Result<()> {
    let address = resolve(&target, limits)
        .await
        .with_context(|| format!("proxy/freedom: failed to open connection to udp:{target}"))?[0];
    let socket = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .context("proxy/freedom: failed to bind outbound UDP socket")?;
    socket
        .connect(address)
        .await
        .context("proxy/freedom: failed to open UDP connection")?;
    let activity = start_forwarding(&mut writer, limits).await?;
    let up = async {
        let result: Result<()> = async {
            let mut buffer = Zeroizing::new(Vec::new());
            loop {
                let mut first = [0];
                if reader
                    .read_some(&mut first)
                    .await
                    .context("read from client")?
                    == 0
                {
                    return Ok(());
                }
                let second = reader.byte().await.context("read UDP length")?;
                let n = u16::from_be_bytes([first[0], second]) as usize;
                ensure!(n <= 65507, "UDP datagram too large");
                buffer.resize(n, 0);
                reader
                    .read_exact(&mut buffer)
                    .await
                    .context("read UDP datagram")?;
                socket
                    .send(&buffer)
                    .await
                    .context("send UDP datagram to destination")?;
                activity.touch();
            }
        }
        .await;
        result.context("proxy/freedom: failed to process request")
    };
    let down = async {
        let result: Result<()> = async {
            let mut buffer = Zeroizing::new(Vec::new());
            loop {
                recv_datagram(&socket, |_, data| {
                    buffer.clear();
                    buffer.reserve(data.len() + 2);
                    buffer.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    buffer.extend_from_slice(data);
                })
                .await
                .context("read UDP datagram from destination")?;
                if buffer.len() == 2 {
                    continue;
                }
                writer
                    .write_all(&buffer)
                    .await
                    .context("write UDP response to client")?;
                activity.touch();
            }
        }
        .await;
        result.context("proxy/freedom: failed to process response")
    };
    tokio::select! { r = up => r, r = down => r, r = activity.idle(limits.idle_timeout_secs) => r }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::{cell::OnceCell, future::ready};
    use tokio::net::TcpSocket;

    #[tokio::test]
    async fn address_forms_share_policy_and_keep_mux_trailers_out_of_hosts() {
        let private = Target::Address("127.0.0.1:53".parse().unwrap());
        for target in [
            Target::parse(53, 1, &[127, 0, 0, 1, 7]).unwrap(),
            Target::parse(53, 2, b"\x09127.0.0.1trailer").unwrap(),
        ] {
            assert_eq!(target, private);
            assert!(resolve(&target, &Limits::default()).await.is_err());
            let allowed = Limits {
                allow_private_destinations: true,
                ..Limits::default()
            };
            assert!(matches!(
                resolve(&target, &allowed).await.unwrap(),
                Cow::Borrowed(_)
            ));
        }
        assert_eq!(
            Target::parse(80, 2, b"\x03a.btail").unwrap().to_string(),
            "a.b:80"
        );
        assert_eq!(
            Target::parse(80, 3, &Ipv6Addr::LOCALHOST.octets())
                .unwrap()
                .to_string(),
            "[::1]:80"
        );
        for (kind, bad) in [
            (1, &[0; 3][..]),
            (2, b""),
            (2, b"\0"),
            (2, b"\x02a"),
            (2, b"\x02a\0"),
            (2, b"\x01\xff"),
            (3, &[0; 15]),
            (9, &[]),
        ] {
            assert!(Target::parse(53, kind, bad).is_err());
        }
        assert!(Target::parse(0, 1, &[1; 4]).is_err());
    }

    #[tokio::test]
    async fn shared_udp_scratch_preserves_datagrams_across_sockets_and_sizes() {
        let bind = || UdpSocket::bind("127.0.0.1:0");
        let a = bind().await.unwrap();
        let b = bind().await.unwrap();
        a.connect(b.local_addr().unwrap()).await.unwrap();
        for size in [1, 1400, 65507, 0, 7] {
            let bytes: Vec<_> = (0..size).map(|i| i as u8).collect();
            a.send(&bytes).await.unwrap();
            b.send_to(b"reply", a.local_addr().unwrap()).await.unwrap();
            let (from, data) = timeout(
                Duration::from_secs(2),
                recv_datagram(&b, |from, payload| (from, payload.to_vec())),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(from, a.local_addr().unwrap());
            assert_eq!(data, bytes);
            let reply = timeout(
                Duration::from_secs(2),
                recv_datagram(&a, |_, data| data.to_vec()),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(reply, b"reply");
        }
    }

    proptest! {
        #[test]
        fn retry_schedule_is_bounded_and_only_retries_transient_errors(
            error_index in 0usize..9, failures in 0usize..6,
        ) {
            let (kind, retryable) = [
                (io::ErrorKind::ConnectionRefused, true),
                (io::ErrorKind::ConnectionReset, true),
                (io::ErrorKind::ConnectionAborted, true),
                (io::ErrorKind::TimedOut, true),
                (io::ErrorKind::HostUnreachable, true),
                (io::ErrorKind::NetworkUnreachable, true),
                (io::ErrorKind::PermissionDenied, false),
                (io::ErrorKind::InvalidInput, false),
                (io::ErrorKind::NotFound, false),
            ][error_index];
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut attempts = 0;
                let start = Instant::now();
                let result = retry_tcp_connect(|| {
                    let failed = attempts < failures;
                    attempts += 1;
                    ready(if failed {
                        Err(io::Error::from(kind))
                    } else {
                        Ok(())
                    })
                })
                .await;
                let expected = if retryable { (failures + 1).min(3) } else { 1 };
                assert_eq!(attempts, expected);
                assert_eq!(result.is_ok(), failures < expected);
                assert_eq!(start.elapsed().as_millis(), [0, 50, 250][expected - 1]);
            });
        }

        #[test]
        fn happy_eyeballs_chooses_the_first_success(primary_ms in 1u64..1000, fallback_ms in 1u64..1000) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let start = Instant::now();
                let result = staggered_connect(
                    async {
                        sleep(Duration::from_millis(primary_ms)).await;
                        Ok(1)
                    },
                    async {
                        sleep(Duration::from_millis(fallback_ms)).await;
                        Ok(2)
                    },
                )
                .await
                .unwrap();
                let fallback_at = 250 + fallback_ms;
                assert_eq!(result, if primary_ms <= fallback_at { 1 } else { 2 });
                assert_eq!(
                    start.elapsed(),
                    Duration::from_millis(primary_ms.min(fallback_at))
                );
            });
        }

        #[test]
        fn half_close_grace_tracks_each_forwarded_chunk(gaps in prop::collection::vec(1u64..800, 2..30)) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap();
            runtime.block_on(async {
                let activity = Activity::new();
                activity
                    .drain_after_eof(
                        async {
                            for gap in gaps {
                                sleep(Duration::from_millis(gap)).await;
                                activity.touch();
                            }
                            Ok(())
                        },
                        1,
                        "test",
                    )
                    .await
                    .unwrap();
                let start = Instant::now();
                let result = activity
                    .drain_after_eof(std::future::pending(), 1, "test")
                    .await;
                assert!(result.is_err());
                assert_eq!(start.elapsed(), Duration::from_secs(1));
            });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_starts_a_distinct_backup_after_250ms() {
        let a = SocketAddr::from(([192, 0, 2, 1], 443));
        let b = SocketAddr::from(([192, 0, 2, 2], 443));
        let c = SocketAddr::from(([192, 0, 2, 3], 443));
        let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        for (addresses, backup) in [(&[a, b, c], b), (&[a, b, v6], v6), (&[v6, v6b, a], a)] {
            let start = Instant::now();
            let result = dial_tcp(
                addresses,
                start + Duration::from_secs(10),
                |addr| async move {
                    if addr == addresses[0] {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                },
            )
            .await
            .unwrap();
            assert_eq!(result, backup);
            assert_eq!(start.elapsed(), Duration::from_millis(250));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn single_family_dial_keeps_slow_success_and_skips_delay_on_error() {
        let a = SocketAddr::from(([192, 0, 2, 1], 443));
        let b = SocketAddr::from(([192, 0, 2, 2], 443));
        let c = SocketAddr::from(([192, 0, 2, 3], 443));
        for (delay, expected) in [(0, b), (30, a), (400, a)] {
            let seen = RefCell::new(Vec::new());
            let start = Instant::now();
            let result = dial_tcp(&[a, b, c], start + Duration::from_secs(10), |addr| {
                seen.borrow_mut().push(addr);
                async move {
                    if addr == a {
                        if delay == 0 {
                            return Err(io::ErrorKind::ConnectionRefused.into());
                        }
                        sleep(Duration::from_millis(delay)).await;
                    } else if delay > 0 {
                        std::future::pending::<()>().await;
                    }
                    Ok(addr)
                }
            })
            .await
            .unwrap();
            assert_eq!(result, expected);
            assert_eq!(start.elapsed(), Duration::from_millis(delay));
            assert_eq!(
                seen.into_inner(),
                if delay == 30 { vec![a] } else { vec![a, b] }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_first_ip_leaves_time_for_another_ip() {
        let first = SocketAddr::from(([192, 0, 2, 1], 443));
        let second = SocketAddr::from(([192, 0, 2, 2], 443));
        for (budget_ms, expected_ms) in [(10000, 2000), (1000, 500)] {
            let start = Instant::now();
            let deadline = start + Duration::from_millis(budget_ms);
            let result = timeout_at(
                deadline,
                connect_candidates(
                    [first, second].into_iter(),
                    deadline,
                    |address| async move {
                        if address == first {
                            std::future::pending::<()>().await;
                        }
                        Ok(address)
                    },
                ),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(result, second);
            assert_eq!(start.elapsed(), Duration::from_millis(expected_ms));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn only_ip_keeps_the_entire_connect_budget() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let address = SocketAddr::from(([192, 0, 2, 1], 443));
        let socket = connect_candidates(std::iter::once(address), deadline, |a| async move {
            sleep(Duration::from_secs(9)).await;
            Ok(a)
        })
        .await
        .unwrap();
        assert_eq!(socket, address);
    }

    #[tokio::test]
    async fn retries_when_the_destination_starts_listening() {
        let socket = TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let address = socket.local_addr().unwrap();
        let mut bound = Some(socket);
        let listener = OnceCell::new();

        let stream = retry_tcp_connect(|| {
            let socket = bound.take();
            let listener = &listener;
            async move {
                let result = TcpStream::connect(address).await;
                if let Some(socket) = socket {
                    assert_eq!(
                        result.as_ref().unwrap_err().kind(),
                        io::ErrorKind::ConnectionRefused
                    );
                    listener.set(socket.listen(1).unwrap()).unwrap();
                }
                result
            }
        })
        .await
        .unwrap();

        let (_, peer) = listener.into_inner().unwrap().accept().await.unwrap();
        assert_eq!(peer, stream.local_addr().unwrap());
    }

    #[tokio::test]
    async fn tcp_connect_surfaces_errors_with_bounded_attempts() {
        for (kind, expected_attempts) in [
            (io::ErrorKind::NetworkUnreachable, 3),
            (io::ErrorKind::PermissionDenied, 1),
        ] {
            let mut attempts = 0;
            let error = retry_tcp_connect(|| {
                attempts += 1;
                ready(Err::<(), _>(io::Error::from(kind)))
            })
            .await
            .unwrap_err();
            assert_eq!(error.kind(), kind);
            assert_eq!(attempts, expected_attempts);
        }
    }
}
