// SPDX-License-Identifier: MPL-2.0
// Wire format shared by v26.11.9 common/mux and v26.12.31 proxy/vless/multiplex.
use crate::{
    config::Limits,
    forward::{self, Activity, Target},
    record::{RECORD_PAYLOAD, Reader, Writer},
};
use anyhow::{Context, Result, ensure};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc},
    task::{AbortHandle, JoinSet},
    time::{Instant, timeout},
};
use zeroize::Zeroizing;

const QUEUE_BYTES: usize = 256 * 1024;
const QUEUE_FRAMES: usize = 32;
const KEEPALIVE: [u8; 6] = [0, 4, 0, 0, 4, 0];
// Both Xray Mux readers reject UDP payloads above common/buf.Size with
// a framing error on the shared carrier. Drop the datagram intact instead.
const MAX_XUDP_REPLY: usize = 8192;

struct Upload {
    target: Option<Target>,
    payload: Zeroizing<Vec<u8>>,
    _credit: OwnedSemaphorePermit,
}

// One binding per generation. A worker can be cancelled while its DATA
// or END is queued. Only the single, non-cancellable writer touches records.
#[derive(Default)]
struct Binding {
    closed: AtomicBool,
    retired: Notify,
}

struct Outbound {
    bytes: Zeroizing<Vec<u8>>,
    binding: Option<Arc<Binding>>,
    terminal: bool,
}

impl Outbound {
    fn control(bytes: Vec<u8>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes),
            binding: None,
            terminal: false,
        }
    }

    fn stale(&self) -> bool {
        self.binding
            .as_ref()
            .is_some_and(|b| b.closed.load(Ordering::Acquire))
    }

    fn written(self, activity: &Activity) {
        if let Some(binding) = self.binding {
            if self.terminal {
                // A child can expire on the same tick as its carrier. Its
                // END acknowledges retirement, not more application traffic.
                binding.retired.notify_one();
            } else {
                activity.touch();
            }
        }
    }
}

// Rejections and unknown-stream replies don't have a worker. Tag those
// ENDs too, so a subsequent NEW can invalidate one still waiting to write.
// Only pending frames can retain a strong reference (bounded by the writer).
#[derive(Default)]
struct PendingEnds(HashMap<u16, Weak<Binding>>);

impl PendingEnds {
    fn cancel(&mut self, id: u16) {
        if let Some(binding) = self.0.remove(&id).and_then(|weak| weak.upgrade()) {
            binding.closed.store(true, Ordering::Release);
        }
    }

    async fn send(&mut self, out: &mpsc::Sender<Outbound>, id: u16, error: bool) -> Result<()> {
        self.0.retain(|_, binding| binding.strong_count() > 0);
        if let std::collections::hash_map::Entry::Vacant(entry) = self.0.entry(id) {
            let binding = Arc::new(Binding::default());
            entry.insert(Arc::downgrade(&binding));
            out.send(Outbound {
                bytes: Zeroizing::new(end(id, error)),
                binding: Some(binding),
                terminal: true,
            })
            .await?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Output {
    sender: mpsc::Sender<Outbound>,
    binding: Arc<Binding>,
}

impl Output {
    fn closed(&self) -> bool {
        self.binding.closed.load(Ordering::Acquire)
    }

    async fn send(&self, bytes: Zeroizing<Vec<u8>>, terminal: bool) -> Result<()> {
        if !self.closed() {
            self.sender
                .send(Outbound {
                    bytes,
                    binding: Some(self.binding.clone()),
                    terminal,
                })
                .await?;
            if terminal {
                // Keep this generation visible to a peer END/reuse until
                // the writer has accepted its final frame.
                self.binding.retired.notified().await;
            }
        }
        Ok(())
    }
}

struct Stream {
    sender: mpsc::Sender<Upload>,
    task: AbortHandle,
    generation: u64,
    binding: Arc<Binding>,
    credit: Arc<Semaphore>,
}

impl Stream {
    fn close(self, reset: bool) {
        self.binding.closed.store(true, Ordering::Release);
        if reset || self.credit.available_permits() == QUEUE_BYTES {
            self.task.abort();
        } else {
            // Peer END disallows further replies, but a clean END must
            // deliver any bytes already accepted before closing the upload.
            self.binding.retired.notify_one();
        }
    }

    async fn queue(&self, target: Option<Target>, payload: Zeroizing<Vec<u8>>) {
        let credit = self
            .credit
            .clone()
            .acquire_many_owned(payload.len() as u32)
            .await
            .expect("Mux byte budget is never closed");
        // A concurrent worker exit already owns the terminal END.
        let _ = self
            .sender
            .send(Upload {
                target,
                payload,
                _credit: credit,
            })
            .await;
    }
}

fn reap_stream(streams: &mut HashMap<u16, Stream>, id: u16, generation: u64) {
    if streams
        .get(&id)
        .is_some_and(|stream| stream.generation == generation)
    {
        streams.remove(&id);
    }
}
struct Frame {
    id: u16,
    status: u8,
    options: u8,
    network: Option<u8>,
    target: Option<Target>,
    payload: Zeroizing<Vec<u8>>,
}

async fn frame(reader: &mut Reader, meta: &mut Vec<u8>) -> Result<Option<Frame>> {
    let mut first = [0];
    if reader.read_some(&mut first).await? == 0 {
        return Ok(None);
    }
    let second = reader.byte().await?;
    let n = u16::from_be_bytes([first[0], second]) as usize;
    ensure!((4..=512).contains(&n), "invalid Mux metadata length");
    meta.resize(n, 0);
    reader.read_exact(meta).await?;
    let id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let options = meta[3];
    ensure!(
        (1..=4).contains(&status) && options & !3 == 0,
        "invalid Mux status/options"
    );
    // A bad address does not destroy framing. Consume the declared payload
    // before rejecting just that ID. Truncated lengths remain fatal.
    let (network, target) = if status == 1 || (status == 2 && n > 4 && meta[4] == 2) {
        let target = if n >= 8 && matches!(meta[4], 1 | 2) {
            let port = u16::from_be_bytes([meta[5], meta[6]]);
            Target::parse(port, meta[7], &meta[8..]).ok()
        } else {
            None
        };
        (Some(meta.get(4).copied().unwrap_or_default()), target)
    } else {
        (None, None)
    };
    let mut payload = Zeroizing::new(Vec::new());
    if options & 1 != 0 {
        let size = reader.u16().await? as usize;
        payload.resize(size, 0);
        reader.read_exact(&mut payload).await?;
    }
    Ok(Some(Frame {
        id,
        status,
        options,
        network,
        target,
        payload,
    }))
}

fn end(id: u16, error: bool) -> Vec<u8> {
    vec![
        0,
        4,
        (id >> 8) as u8,
        id as u8,
        3,
        if error { 2 } else { 0 },
    ]
}

fn response(id: u16, payload: &[u8], source: Option<SocketAddr>) -> Vec<u8> {
    // Header and payload share one allocation. Use the same IPv4 form
    // for native and IPv4-mapped sources on our dual-stack UDP socket.
    let mut out = Vec::with_capacity(payload.len() + if source.is_some() { 28 } else { 8 });
    out.extend_from_slice(&[0, 4, (id >> 8) as u8, id as u8, 2, 1]);
    if let Some(source) = source {
        out.push(2);
        out.extend_from_slice(&source.port().to_be_bytes());
        match source.ip().to_canonical() {
            IpAddr::V4(ip) => {
                out.push(1);
                out.extend_from_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.push(3);
                out.extend_from_slice(&ip.octets());
            }
        }
        out[1] = (out.len() - 2) as u8;
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

async fn tcp_stream(
    id: u16,
    target: &Target,
    mut incoming: mpsc::Receiver<Upload>,
    output: Output,
    limits: Limits,
    activity: Arc<Activity>,
    log_connection: Option<u64>,
) -> Result<()> {
    let mut socket = forward::connect_tcp(target, &limits, log_connection, Some(id)).await?;
    let stream_activity = Activity::new();
    let mut first_reply = log_connection.map(|id| (id, tokio::time::Instant::now()));
    let (mut read, mut write) = socket.split();
    let up = async {
        while let Some(data) = incoming.recv().await {
            write
                .write_all(&data.payload)
                .await
                .context("write request data to destination")?;
            activity.touch();
            stream_activity.touch();
        }
        write
            .shutdown()
            .await
            .context("half-close destination write")?;
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        // Leave room for the Mux header so a full read fits one encrypted record.
        let mut buffer = Zeroizing::new(vec![0; RECORD_PAYLOAD - 8]);
        loop {
            let n = read
                .read(&mut buffer)
                .await
                .context("read response data from destination")?;
            if n == 0 {
                return Ok::<_, anyhow::Error>(());
            }
            if let Some((connection, start)) = first_reply.take() {
                eprintln!(
                    "connection={connection} mux_stream={id} first_downlink_ms={}",
                    start.elapsed().as_millis()
                );
            }
            output
                .send(Zeroizing::new(response(id, &buffer[..n], None)), false)
                .await?;
            activity.touch();
            stream_activity.touch();
        }
    };
    tokio::pin!(up, down);
    tokio::select! {
        r = &mut up => {
            r.context("proxy/freedom: failed to process request")?;
            if output.closed() { return Ok(()); }
            stream_activity.drain_after_eof(&mut down, limits.half_close_timeout_secs, "Mux downlink")
                .await
                .context("proxy/freedom: failed to process response")?;
        },
        r = &mut down => r.context("proxy/freedom: failed to process response")?,
        r = stream_activity.idle(limits.idle_timeout_secs) => return r,
    }
    Ok(())
}

// Remember only destinations this stream sent to. A long-lived XUDP
// association can visit many more peers than fit in the reply allowlist.
#[derive(Default)]
struct UdpPeers {
    recent: HashMap<SocketAddr, u64>,
    sequence: u64,
}

impl UdpPeers {
    fn sent(&mut self, address: SocketAddr) {
        if self.recent.len() == 64 && !self.recent.contains_key(&address) {
            let oldest = *self.recent.iter().min_by_key(|(_, tick)| **tick).unwrap().0;
            self.recent.remove(&oldest);
        }
        self.sequence = self.sequence.saturating_add(1);
        self.recent.insert(address, self.sequence);
    }

    fn received(&mut self, address: &SocketAddr) -> bool {
        let Some(tick) = self.recent.get_mut(address) else {
            return false;
        };
        self.sequence = self.sequence.saturating_add(1);
        *tick = self.sequence;
        true
    }
}

async fn udp_stream(
    id: u16,
    default: &Target,
    mut incoming: mpsc::Receiver<Upload>,
    output: Output,
    limits: Limits,
    activity: Arc<Activity>,
) -> Result<()> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(false)?;
    socket.set_nonblocking(true)?;
    socket.bind(&"[::]:0".parse::<SocketAddr>()?.into())?;
    let socket = UdpSocket::from_std(socket.into())?;
    // Both directions are polled in this task. No lock spans an await.
    let allowed = std::sync::Mutex::new(UdpPeers::default());
    let stream_activity = Activity::new();
    let up = async {
        while let Some(data) = incoming.recv().await {
            ensure!(data.payload.len() <= 65507, "Mux UDP datagram too large");
            let target = data.target.as_ref().unwrap_or(default);
            let address = forward::resolve(target, &limits).await.with_context(|| {
                format!("proxy/freedom: failed to open connection to udp:{target}")
            })?[0];
            let address = match address {
                SocketAddr::V4(a) => SocketAddr::new(IpAddr::V6(a.ip().to_ipv6_mapped()), a.port()),
                a => a,
            };
            socket
                .send_to(&data.payload, address)
                .await
                .context("send UDP datagram to destination")?;
            allowed
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .sent(address);
            activity.touch();
            stream_activity.touch();
        }
        Ok::<_, anyhow::Error>(())
    };
    let down = async {
        loop {
            let packet = forward::recv_datagram(&socket, |source, data| {
                let known = allowed
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .received(&source);
                (known && (1..=MAX_XUDP_REPLY).contains(&data.len()))
                    .then(|| Zeroizing::new(response(id, data, Some(source))))
            })
            .await
            .context("read UDP datagram from destination")?;
            if let Some(packet) = packet {
                output.send(packet, false).await?;
                activity.touch();
                stream_activity.touch();
            }
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        r = up => r.context("proxy/freedom: failed to process request"),
        r = down => r.context("proxy/freedom: failed to process response"),
        r = stream_activity.idle(limits.idle_timeout_secs) => r,
    }
}

pub async fn serve(
    mut reader: Reader,
    mut writer: Writer,
    limits: &Limits,
    budget: Arc<Semaphore>,
    log_connection: Option<u64>,
) -> Result<()> {
    let activity = Arc::new(forward::start_forwarding(&mut writer, limits).await?);
    let (out, mut outgoing) = mpsc::channel::<Outbound>(8);
    let mut tasks = JoinSet::new();
    let mut streams: HashMap<u16, Stream> = HashMap::new();
    let mut generation = 0u64;
    let write = async {
        while let Some(packet) = outgoing.recv().await {
            if packet.stale() {
                continue;
            }
            writer.write_all(&packet.bytes).await?;
            packet.written(&activity);
        }
        writer.shutdown().await
    };
    let read = async {
        let mut meta = Vec::new();
        let mut pending_ends = PendingEnds::default();
        let mut tcp_carrier = false;
        let interval = Duration::from_secs(limits.mux_keepalive_secs);
        let ping = tokio::time::sleep(interval);
        tokio::pin!(ping);
        loop {
            // Keep the same in-flight read across stream completions. Dropping
            // it mid-frame would discard part of the metadata or payload.
            let next = frame(&mut reader, &mut meta);
            tokio::pin!(next);
            let f = loop {
                tokio::select! {
                    done = tasks.join_next(), if !tasks.is_empty() => {
                        if let Some(Ok((id, version))) = done { reap_stream(&mut streams, id, version); }
                    },
                    _ = &mut ping, if !interval.is_zero() && tcp_carrier => {
                        // TCP keepalive cannot cross a proxy hop. A metadata-only
                        // Mux KeepAlive can. Never send it on standalone XUDP or
                        // count it as application progress for the idle timeout.
                        // Xray may also reuse an empty pool for up to 32 s.
                        let due = activity.last_forwarded_at() + interval;
                        let now = Instant::now();
                        if due <= now {
                            let _ = out.try_send(Outbound::control(KEEPALIVE.to_vec()));
                        }
                        ping.as_mut().reset(if due <= now { now + interval } else { due });
                    }
                    result = &mut next => match result? {
                        Some(f) => break f,
                        None => {
                            // A clean transport FIN leaves the client able to
                            // read. Close upload channels but keep workers and
                            // their output senders alive for the final replies.
                            streams.clear();
                            drop(out);
                            return Ok::<_, anyhow::Error>(());
                        }
                    }
                }
            };
            activity.touch();
            if f.status == 1 {
                pending_ends.cancel(f.id);
            }
            if f.network.is_some() && f.target.is_none() {
                if let Some(stream) = streams.remove(&f.id) {
                    stream.close(true);
                }
                pending_ends.send(&out, f.id, true).await?;
                continue;
            }
            match f.status {
                1 => {
                    // Xray allows a new binding to replace a wire ID. Invalidate
                    // queued replies from the old binding, not the whole carrier.
                    if let Some(previous) = streams.remove(&f.id) {
                        previous.close(true);
                    }
                    while let Some(done) = tasks.try_join_next() {
                        if let Ok((id, version)) = done {
                            reap_stream(&mut streams, id, version);
                        }
                    }
                    if budget.available_permits() == 0 && !tasks.is_empty() {
                        // Give just-aborted children a chance to release permits.
                        tokio::task::yield_now().await;
                    }
                    let permit = if streams.len() < limits.max_mux_streams {
                        budget.clone().try_acquire_owned().ok()
                    } else {
                        None
                    };
                    if permit.is_none() {
                        if let Some(connection) = log_connection {
                            let reason = if streams.len() >= limits.max_mux_streams {
                                "max_mux_streams"
                            } else {
                                "max_connections"
                            };
                            eprintln!(
                                "connection={connection} mux_stream={} event=mux_rejected reason={reason}",
                                f.id
                            );
                        }
                        pending_ends.send(&out, f.id, true).await?;
                        continue;
                    }
                    let (sender, receiver) = mpsc::channel(QUEUE_FRAMES);
                    let credit = Arc::new(Semaphore::new(QUEUE_BYTES));
                    let binding = Arc::new(Binding::default());
                    let target = f.target.context("missing Mux destination")?;
                    // Queue the first payload before the worker can fail and drop its receiver.
                    if f.options & 1 != 0 {
                        sender
                            .send(Upload {
                                target: None,
                                _credit: credit
                                    .clone()
                                    .try_acquire_many_owned(f.payload.len() as u32)?,
                                payload: f.payload,
                            })
                            .await?;
                    }
                    let output = Output {
                        sender: out.clone(),
                        binding: binding.clone(),
                    };
                    let settings = limits.clone();
                    let activity = activity.clone();
                    let id = f.id;
                    let tcp = f.network == Some(1);
                    tcp_carrier |= tcp;
                    generation = generation
                        .checked_add(1)
                        .context("Mux generation counter exhausted")?;
                    let version = generation;
                    let task = tasks.spawn(async move {
                        let _permit = permit;
                        let grace = Duration::from_secs(settings.half_close_timeout_secs);
                        let transfer = async {
                            if tcp {
                                tcp_stream(id, &target, receiver, output.clone(), settings, activity, log_connection).await
                            } else {
                                udp_stream(id, &target, receiver, output.clone(), settings, activity).await
                            }
                        };
                        tokio::pin!(transfer);
                        let result = tokio::select! {
                            result = &mut transfer => result,
                            _ = output.binding.retired.notified() => {
                                let _ = timeout(grace, &mut transfer).await;
                                return (id, version);
                            }
                        };
                        if let Err(e) = &result {
                            let chain = e.chain().map(ToString::to_string).collect::<Vec<_>>().join(" > ");
                            eprintln!("mux_stream={id} destination={target} error=common/mux: failed to handle mux stream > {chain}");
                        }
                        let _ = output.send(Zeroizing::new(end(id, result.is_err())), true).await;
                        (id, version)
                    });
                    streams.insert(
                        f.id,
                        Stream {
                            sender,
                            task,
                            generation: version,
                            binding,
                            credit,
                        },
                    );
                }
                2 if f.options & 1 != 0 => {
                    if let Some(stream) = streams.get(&f.id) {
                        // Give a healthy burst bounded backpressure, but a
                        // wedged destination must not own the reader forever.
                        if timeout(
                            Duration::from_secs(limits.mux_queue_timeout_secs),
                            stream.queue(f.target, f.payload),
                        )
                        .await
                        .is_err()
                        {
                            if let Some(stalled) = streams.remove(&f.id) {
                                stalled.close(true);
                            }
                            if let Some(connection) = log_connection {
                                eprintln!(
                                    "connection={connection} mux_stream={} event=mux_rejected reason=upload_stalled",
                                    f.id
                                );
                            }
                            pending_ends.send(&out, f.id, true).await?;
                        }
                    } else {
                        pending_ends.send(&out, f.id, false).await?;
                    }
                }
                3 => {
                    if let Some(stream) = streams.remove(&f.id) {
                        stream.close(f.options & 2 != 0);
                    }
                }
                2 | 4 => {}
                _ => unreachable!(),
            }
        }
    };
    tokio::pin!(write);
    tokio::select! {
        r = read => {
            r?;
            activity.drain_after_eof(&mut write, limits.half_close_timeout_secs, "Mux downlink").await
        }
        r = &mut write => r,
        r = activity.idle(limits.idle_timeout_secs) => r,
    }
    // Dropping JoinSet aborts all stream tasks and releases global permits.
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::time::Duration;
    use tokio::time::timeout;

    #[tokio::test(start_paused = true)]
    async fn only_data_writes_renew_the_carrier_idle_deadline() {
        let activity = Activity::new();
        let (sender, mut queue) = mpsc::channel(2);
        let output = Output {
            sender,
            binding: Arc::default(),
        };
        tokio::time::advance(Duration::from_secs(1)).await;
        output
            .send(Zeroizing::new(response(1, b"data", None)), false)
            .await
            .unwrap();
        queue.recv().await.unwrap().written(&activity);
        let last_data = activity.last_forwarded_at();
        assert_eq!(last_data, Instant::now());

        // Reproduce the child timeout winning the race with the carrier
        // timer. Its END must wake the child without starting a new window.
        tokio::time::advance(Duration::from_secs(3)).await;
        let end_sent = output.send(Zeroizing::new(end(1, true)), true);
        let write_end = async { queue.recv().await.unwrap().written(&activity) };
        let (result, ()) = tokio::join!(end_sent, write_end);
        result.unwrap();
        assert_eq!(activity.last_forwarded_at(), last_data);
        let mut pending = PendingEnds::default();
        pending.send(&output.sender, 2, true).await.unwrap();
        queue.recv().await.unwrap().written(&activity);
        Outbound::control(KEEPALIVE.to_vec()).written(&activity);
        assert_eq!(activity.last_forwarded_at(), last_data);
    }

    #[tokio::test]
    async fn reuse_cancels_only_the_rejected_ids_pending_end() {
        let (out, mut frames) = mpsc::channel(3);
        let mut pending = PendingEnds::default();
        pending.send(&out, 1, true).await.unwrap();
        pending.send(&out, 1, false).await.unwrap();
        pending.send(&out, 2, true).await.unwrap();
        pending.cancel(1);
        pending.send(&out, 1, false).await.unwrap();
        assert!(frames.try_recv().unwrap().stale());
        for (id, failed) in [(2, true), (1, false)] {
            let frame = frames.try_recv().unwrap();
            assert!(!frame.stale());
            assert_eq!(*frame.bytes, end(id, failed));
        }
        assert!(frames.try_recv().is_err());
    }

    #[test]
    fn xudp_rotates_old_peers_and_rejects_unknown_sources() {
        let peer = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut peers = UdpPeers::default();
        for port in 1..=64 {
            peers.sent(peer(port));
        }
        assert!(!peers.received(&peer(65)));
        assert!(peers.received(&peer(1)));
        peers.sent(peer(2));
        peers.sent(peer(65));
        assert_eq!(peers.recent.len(), 64);
        assert!(!peers.received(&peer(3)));
        for port in [1, 2, 64, 65] {
            assert!(peers.received(&peer(port)));
        }
    }

    proptest! {
        #[test]
        fn completion_removes_only_the_matching_stream_generation(
            id in any::<u16>(), completion_id in any::<u16>(),
            generation in any::<u64>(), completion_generation in any::<u64>(),
            matching_id in any::<bool>(), matching_generation in any::<bool>(),
        ) {
            let completion_id = if matching_id {
                id
            } else {
                completion_id
            };
            let completion_generation = if matching_generation {
                generation
            } else {
                completion_generation
            };
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let mut tasks = JoinSet::<()>::new();
                let task = tasks.spawn(std::future::pending());
                let (sender, _) = mpsc::channel(1);
                let mut streams = HashMap::new();
                streams.insert(
                    id,
                    Stream {
                        sender,
                        task,
                        generation,
                        binding: Arc::default(),
                        credit: Arc::new(Semaphore::new(QUEUE_BYTES)),
                    },
                );
                reap_stream(&mut streams, completion_id, completion_generation);
                assert_eq!(
                    streams.contains_key(&id),
                    id != completion_id || generation != completion_generation
                );
            });
        }
    }
    #[tokio::test]
    async fn half_closed_mux_stream_preserves_active_downlink() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (upload, incoming) = mpsc::channel(2);
        upload
            .send(Upload {
                target: None,
                payload: Zeroizing::new(b"upload".to_vec()),
                _credit: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
            })
            .await
            .unwrap();
        drop(upload);
        let (sender, mut packets) = mpsc::channel(2);
        let output = Output {
            sender,
            binding: Arc::default(),
        };
        let destination = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            socket.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, b"upload");
            for payload in [b"delayed ".as_slice(), b"response"] {
                tokio::time::sleep(Duration::from_millis(650)).await;
                socket.write_all(payload).await.unwrap();
            }
        };
        let target = Target::Address(address);
        let forwarding = tcp_stream(
            17,
            &target,
            incoming,
            output,
            Limits {
                allow_private_destinations: true,
                half_close_timeout_secs: 1,
                ..Limits::default()
            },
            Arc::new(Activity::new()),
            None,
        );
        let receiving = async {
            let mut response = Vec::new();
            while let Some(packet) = packets.recv().await {
                response.extend_from_slice(&packet.bytes[8..]);
            }
            assert_eq!(response, b"delayed response");
        };
        timeout(Duration::from_secs(3), async {
            let (_, forwarded, _) = tokio::join!(destination, forwarding, receiving);
            forwarded.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn old_completion_does_not_remove_reused_session_id() {
        let mut tasks = JoinSet::<()>::new();
        let task = tasks.spawn(std::future::pending());
        let (sender, _) = mpsc::channel(1);
        let mut streams = HashMap::new();
        streams.insert(
            17,
            Stream {
                sender,
                task,
                generation: 2,
                binding: Arc::default(),
                credit: Arc::new(Semaphore::new(QUEUE_BYTES)),
            },
        );
        reap_stream(&mut streams, 17, 1);
        assert!(streams.contains_key(&17));
        reap_stream(&mut streams, 17, 2);
        assert!(!streams.contains_key(&17));
    }
}
