// SPDX-License-Identifier: MPL-2.0
//! XHTTP packet-up, default path metadata and POST body, per Xray v26.12.31.
//! TLS, ECH and browser HTTP/2 terminate at the edge. cloudflared forwards
//! independent HTTP/1.1 requests, potentially on different connections.
use crate::{Inbound, Node};
use http_body_util::{BodyExt, Limited};
use hyper::{
    Method, Request, Response, StatusCode,
    body::{Body, Bytes, Frame, Incoming, SizeHint},
    header::{CACHE_CONTROL, CONTENT_TYPE, REFERER},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rand::Rng;
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    convert::Infallible,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf, ReadHalf},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinHandle,
    time::{Instant as Clock, timeout, timeout_at},
};
use uuid::Uuid;

const MAX_POST: usize = 1_000_000;
const BUFFERED_POSTS: usize = 30;
const MAX_BUFFERED_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECENTLY_CLOSED: usize = 4096;
const HEADER_BUFFER: usize = 32 * 1024;
const WAIT: Duration = Duration::from_secs(30);

struct Packet {
    seq: u64,
    data: Bytes,
    // Includes bodies being read, unbound sessions, and out-of-order packets.
    _budget: OwnedSemaphorePermit,
}

struct Slot {
    created: Clock,
    tx: mpsc::Sender<Packet>,
    // Exactly one GET can take this receiver.
    rx: Option<mpsc::Receiver<Packet>>,
}

impl Slot {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(BUFFERED_POSTS);
        Self {
            created: Clock::now(),
            tx,
            rx: Some(rx),
        }
    }
}

#[derive(Default)]
struct Registry {
    slots: HashMap<Uuid, Slot>,
    closed: HashSet<Uuid>,
    closed_at: VecDeque<(Clock, Uuid)>,
}

impl Registry {
    fn forget_oldest(&mut self) {
        if let Some((_, id)) = self.closed_at.pop_front() {
            self.closed.remove(&id);
        }
    }
}

#[derive(Default)]
struct Sessions(Mutex<Registry>);

impl Sessions {
    fn access<T>(
        &self,
        id: Uuid,
        limit: usize,
        f: impl FnOnce(&mut Slot) -> T,
    ) -> Result<T, StatusCode> {
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if table.closed.contains(&id) {
            return Err(StatusCode::GONE);
        }
        if table.slots.len() >= limit && !table.slots.contains_key(&id) {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(f(table.slots.entry(id).or_insert_with(Slot::new)))
    }

    fn remove(&self, id: Uuid) {
        // A final POST may arrive after the GET was cancelled. Do not let
        // retries create a new unbound session and starve unrelated users.
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if table.slots.remove(&id).is_some() {
            if table.closed.len() == MAX_RECENTLY_CLOSED {
                table.forget_oldest();
            }
            table.closed.insert(id);
            table.closed_at.push_back((Clock::now(), id));
        }
    }

    fn discard_empty(&self, id: Uuid) {
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if table.slots.get(&id).is_some_and(|slot| {
            slot.rx.as_ref().is_some_and(mpsc::Receiver::is_empty) && slot.tx.strong_count() == 1
        }) {
            table.slots.remove(&id);
        }
    }

    fn prune(&self) {
        let mut table = self.0.lock().unwrap_or_else(|e| e.into_inner());
        table
            .slots
            .retain(|_, s| s.rx.is_none() || s.created.elapsed() < WAIT);
        while table
            .closed_at
            .front()
            .is_some_and(|(at, _)| at.elapsed() >= WAIT)
        {
            table.forget_oldest();
        }
    }
}

// A first POST can be invalid or cancelled while its body is being read.
// Release an unbound slot unless a GET or a concurrent POST still needs it.
struct EarlyPost<'a>(&'a Sessions, Uuid);

impl Drop for EarlyPost<'_> {
    fn drop(&mut self) {
        self.0.discard_empty(self.1);
    }
}

// Tie the logical slot to the proxy task, not to hyper's ability to flush
// a final response chunk to a slow or disconnected downstream.
struct SessionGuard(Arc<Sessions>, Uuid);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.remove(self.1);
    }
}

pub struct Server {
    node: Arc<Node>,
    prefix: String,
    sessions: Arc<Sessions>,
    bytes: Arc<Semaphore>,
}

impl Server {
    pub fn new(node: Arc<Node>, path: &str) -> Self {
        Self {
            node,
            prefix: format!("{}/", path.trim_end_matches('/')),
            sessions: Arc::default(),
            bytes: Arc::new(Semaphore::new(MAX_BUFFERED_BYTES)),
        }
    }

    pub fn prune(&self) {
        self.sessions.prune();
    }

    pub async fn serve(&self, socket: TcpStream, peer: SocketAddr, id: u64) {
        let service = service_fn(|request| async move {
            let response = match self.request(request, peer, id).await {
                Ok(body) => success(body),
                Err(status) => {
                    let mut reply = Response::new(Reply(None));
                    *reply.status_mut() = status;
                    reply
                        .headers_mut()
                        .insert(CACHE_CONTROL, "no-store".parse().unwrap());
                    reply
                }
            };
            Ok::<_, Infallible>(response)
        });
        let result = http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(Duration::from_secs(10))
            .max_buf_size(HEADER_BUFFER)
            .serve_connection(TokioIo::new(socket), service)
            .await;
        if let Err(error) = result
            && self.node.config.log_connections
        {
            eprintln!("connection={id} event=xhttp_connection_closed error={error}");
        }
    }

    async fn request(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
        id: u64,
    ) -> Result<Reply, StatusCode> {
        let (session, seq) = route(&request, &self.prefix).ok_or(StatusCode::NOT_FOUND)?;
        let limit = self.node.config.limits.max_connections;
        if let Some(seq) = seq {
            let (_early, tx) = self.sessions.access(session, limit, |slot| {
                let guard = slot
                    .rx
                    .is_some()
                    .then(|| EarlyPost(&self.sessions, session));
                (guard, slot.tx.clone())
            })?;
            // Backpressure is per session. Never let a backlog of blocked
            // POSTs consume the shared memory budget just waiting to enqueue.
            let permit = timeout(WAIT, tx.reserve())
                .await
                .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?
                .map_err(|_| StatusCode::CONFLICT)?;
            let data = self.read_packet(request.into_body(), seq).await?;
            if tx.is_closed() {
                return Err(StatusCode::CONFLICT);
            }
            permit.send(data);
            return Ok(Reply(None));
        }
        if !request.body().is_end_stream() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let rx = self
            .sessions
            .access(session, limit, |slot| slot.rx.take())?
            .ok_or(StatusCode::FORBIDDEN)?;
        let (inbound, bridge) = tokio::io::duplex(64 * 1024);
        let (download, upload) = tokio::io::split(bridge);
        let node = self.node.clone();
        let guard = SessionGuard(self.sessions.clone(), session);
        let worker = tokio::spawn(async move {
            let _guard = guard;
            tokio::select! {
                () = node.handle(Inbound::Xhttp(inbound), peer, id, Instant::now()) => {}
                result = pump(rx, upload) => {
                    if let Err(error) = result && node.config.log_connections {
                        eprintln!("connection={id} event=xhttp_upload_failed error={error}");
                    }
                }
            }
        });
        Ok(Reply(Some(Download { download, worker })))
    }

    async fn read_packet(&self, body: Incoming, seq: u64) -> Result<Packet, StatusCode> {
        let length = body.size_hint().exact().unwrap_or(MAX_POST as u64);
        if length > MAX_POST as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // Reserve before reading. For chunked bodies the final size isn't
        // known yet, so reserve the maximum, then return unused capacity.
        let mut budget = self
            .bytes
            .clone()
            .try_acquire_many_owned(length.max(4096) as u32)
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let data = timeout(WAIT, Limited::new(body, length as usize).collect())
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            .map_err(|e| {
                if e.is::<http_body_util::LengthLimitError>() {
                    StatusCode::PAYLOAD_TOO_LARGE
                } else {
                    StatusCode::BAD_REQUEST
                }
            })?
            .to_bytes();
        if data.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        // A small Bytes slice can otherwise pin a whole hyper read buffer
        // while it is waiting for the GET or an earlier POST.
        let data = if data.len() < HEADER_BUFFER {
            Bytes::copy_from_slice(&data)
        } else {
            data
        };
        let unused = budget.num_permits() - data.len().max(4096);
        drop(budget.split(unused));
        Ok(Packet {
            seq,
            data,
            _budget: budget,
        })
    }
}

fn route<B>(request: &Request<B>, prefix: &str) -> Option<(Uuid, Option<u64>)> {
    let tail = request.uri().path().strip_prefix(prefix)?;
    let (session, seq) = match (request.method(), tail.split_once('/')) {
        (&Method::GET, None) => (tail, None),
        (&Method::POST, Some((session, seq)))
            if seq.len() <= 20 && seq.bytes().all(|b| b.is_ascii_digit()) =>
        {
            (session, Some(seq.parse().ok()?))
        }
        _ => return None,
    };
    if session.len() != 36 {
        return None;
    }
    let id = Uuid::parse_str(session).ok()?;
    let query = match request.headers().get(REFERER) {
        Some(value) => value.to_str().ok()?.split_once('?')?.1,
        None => request.uri().query()?,
    };
    let padding = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("x_padding="))?;
    (100..=1000).contains(&padding.len()).then_some((id, seq))
}

fn success(body: Reply) -> Response<Reply> {
    let download = body.0.is_some();
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, "no-store".parse().unwrap());
    let length = rand::thread_rng().gen_range(100..=1000);
    headers.insert("x-padding", "X".repeat(length).parse().unwrap());
    if download {
        headers.insert("x-accel-buffering", "no".parse().unwrap());
        headers.insert(CONTENT_TYPE, "text/event-stream".parse().unwrap());
    }
    response
}

// CDN retries can duplicate POSTs. Only the first copy of each sequence is
// admitted. A missing packet has a deadline that later arrivals cannot extend.
async fn pump(
    mut rx: mpsc::Receiver<Packet>,
    mut upload: impl AsyncWrite + Unpin,
) -> io::Result<()> {
    let mut next = 0u64;
    let mut pending = BTreeMap::new();
    let mut gap = None;
    loop {
        let packet = match gap {
            Some(deadline) => timeout_at(deadline, rx.recv())
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "missing XHTTP POST"))?,
            None => rx.recv().await,
        };
        let Some(packet) = packet else { return Ok(()) };
        // timeout_at can still return a ready packet after its deadline.
        if gap.is_some_and(|deadline| Clock::now() >= deadline) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "missing XHTTP POST",
            ));
        }
        if packet.seq < next {
            continue;
        }
        if packet.seq - next > BUFFERED_POSTS as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "XHTTP reorder window exceeded",
            ));
        }
        pending.entry(packet.seq).or_insert(packet);
        while let Some(packet) = pending.remove(&next) {
            upload.write_all(&packet.data).await?;
            next = next.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
            gap = None;
        }
        if !pending.is_empty() {
            gap.get_or_insert_with(|| Clock::now() + WAIT);
        }
    }
}

struct Download {
    download: ReadHalf<DuplexStream>,
    worker: JoinHandle<()>,
}

impl Drop for Download {
    fn drop(&mut self) {
        // A cancelled GET must also release pending uploads and any Mux
        // children. Never detach a live proxy when hyper drops its body.
        self.worker.abort();
    }
}

struct Reply(Option<Download>);

impl Body for Reply {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let Some(stream) = &mut self.0 else {
            return Poll::Ready(None);
        };
        let mut storage = [0; 16 * 1024];
        let mut reader = ReadBuf::new(&mut storage);
        std::task::ready!(Pin::new(&mut stream.download).poll_read(cx, &mut reader))?;
        if reader.filled().is_empty() {
            self.0 = None;
            Poll::Ready(None)
        } else {
            Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(
                reader.filled(),
            )))))
        }
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        if self.is_end_stream() {
            SizeHint::with_exact(0)
        } else {
            SizeHint::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    fn packet(seq: u64, data: &'static [u8]) -> Packet {
        Packet {
            seq,
            data: Bytes::from_static(data),
            _budget: Arc::new(Semaphore::new(1)).try_acquire_owned().unwrap(),
        }
    }

    #[test]
    fn default_path_metadata_requires_padding_and_exact_segments() {
        let session = Uuid::new_v4();
        let request = |method: &str, suffix: &str, n| {
            Request::builder()
                .method(method)
                .uri(format!("/test/{session}{suffix}"))
                .header(
                    REFERER,
                    format!("https://example.com/test/?x_padding={}", "X".repeat(n)),
                )
                .body(())
                .unwrap()
        };
        for n in [100, 1000] {
            assert_eq!(
                route(&request("GET", "", n), "/test/"),
                Some((session, None))
            );
            assert_eq!(
                route(&request("POST", "/0", n), "/test/"),
                Some((session, Some(0)))
            );
        }
        for n in [0, 99, 1001] {
            assert!(route(&request("GET", "", n), "/test/").is_none());
        }
        for suffix in [
            "",
            "/",
            "/+1",
            "/-1",
            "/abc",
            "/1/2",
            "/18446744073709551616",
        ] {
            assert!(route(&request("POST", suffix, 200), "/test/").is_none());
        }
        assert!(route(&request("GET", "/1", 200), "/test/").is_none());
        assert!(route(&request("GET", "", 200), "/wrong/").is_none());
        let query = Request::builder()
            .uri(format!("/{session}?x_padding={}", "X".repeat(150)))
            .body(())
            .unwrap();
        assert_eq!(route(&query, "/"), Some((session, None)));
    }

    #[tokio::test(start_paused = true)]
    async fn early_posts_expire_but_bound_get_survives_and_is_unique() {
        let table = Sessions::default();
        let first = Uuid::new_v4();
        let second = Uuid::new_v4();
        let early = table.access(first, 1, |s| s.tx.clone()).unwrap();
        assert!(table.access(second, 1, |_| ()).is_err());
        tokio::time::advance(WAIT).await;
        table.prune();
        assert!(early.is_closed());
        let tx = table.access(second, 1, |s| s.tx.clone()).unwrap();
        tx.send(packet(0, b"first")).await.unwrap();
        let mut rx = table.access(second, 1, |s| s.rx.take()).unwrap().unwrap();
        tokio::time::advance(WAIT).await;
        table.prune();
        assert!(table.access(second, 1, |s| s.rx.take()).unwrap().is_none());
        assert_eq!(rx.recv().await.unwrap().data, b"first"[..]);
        table.remove(second);
        assert!(table.access(first, 1, |_| ()).is_ok());
    }

    #[tokio::test]
    async fn cancelled_early_upload_frees_only_an_unused_slot() {
        let sessions = Sessions::default();
        let id = Uuid::new_v4();
        let other = Uuid::new_v4();
        let first = EarlyPost(&sessions, id);
        let last = EarlyPost(&sessions, id);
        let tx = sessions.access(id, 1, |s| s.tx.clone()).unwrap();
        let permit = tx.reserve_owned().await.unwrap();
        drop(first);
        assert!(sessions.access(other, 1, |_| ()).is_err());
        drop(permit);
        drop(last);
        let tx = sessions.access(other, 1, |s| s.tx.clone()).unwrap();
        tx.send(packet(0, b"accepted")).await.unwrap();
        drop(tx);
        drop(EarlyPost(&sessions, other));
        assert!(sessions.access(id, 1, |_| ()).is_err());
        let mut rx = sessions.access(other, 1, |s| s.rx.take()).unwrap().unwrap();
        assert_eq!(rx.recv().await.unwrap().data, b"accepted"[..]);
    }

    #[tokio::test]
    async fn recent_ids_cannot_reopen_sessions_or_exhaust_the_live_budget() {
        let sessions = Arc::new(Sessions::default());
        let first = Uuid::new_v4();
        for i in 0..=MAX_RECENTLY_CLOSED {
            let id = if i == 0 { first } else { Uuid::new_v4() };
            let guard = SessionGuard(sessions.clone(), id);
            sessions.access(id, 1, |s| s.rx.take()).unwrap().unwrap();
            drop(guard);
            assert_eq!(sessions.access(id, 1, |_| ()), Err(StatusCode::GONE));
        }
        assert!(sessions.access(first, 1, |_| ()).is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn late_post_block_expires() {
        let table = Sessions::default();
        let id = Uuid::new_v4();
        table.access(id, 1, |_| ()).unwrap();
        table.remove(id);
        assert_eq!(table.access(id, 1, |_| ()), Err(StatusCode::GONE));
        tokio::time::advance(WAIT).await;
        table.prune();
        assert!(table.access(id, 1, |_| ()).is_ok());
    }

    #[tokio::test]
    async fn reordered_posts_and_retries_deliver_exactly_once_across_partial_writes() {
        let (tx, rx) = mpsc::channel(8);
        for (seq, data) in [
            (2, b"C" as &[u8]),
            (2, b"bad"),
            (0, b"A"),
            (1, b"B"),
            (0, b"retry"),
            (3, b"DEFG"),
        ] {
            tx.send(packet(seq, data)).await.unwrap();
        }
        drop(tx);
        let (up, mut down) = tokio::io::duplex(2);
        let mut bytes = Vec::new();
        let (r, n) = tokio::join!(pump(rx, up), down.read_to_end(&mut bytes));
        r.unwrap();
        assert_eq!(n.unwrap(), 7);
        assert_eq!(&bytes, b"ABCDEFG");
    }

    #[tokio::test(start_paused = true)]
    async fn missing_post_deadline_is_not_extended_by_later_posts() {
        let (tx, rx) = mpsc::channel(8);
        tx.send(packet(1, b"B")).await.unwrap();
        let start = Clock::now();
        let worker = tokio::spawn(pump(rx, tokio::io::sink()));
        tokio::task::yield_now().await;
        tokio::time::advance(WAIT / 2).await;
        tx.send(packet(2, b"C")).await.unwrap();
        let err = worker.await.unwrap().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < WAIT + Duration::from_secs(1));
    }

    #[tokio::test]
    async fn large_gap_rejected_without_sending_truncated_bytes() {
        let (tx, rx) = mpsc::channel(1);
        tx.send(packet(u64::MAX, b"late")).await.unwrap();
        let mut bytes = Vec::new();
        assert_eq!(
            pump(rx, &mut bytes).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert!(bytes.is_empty());
    }
}
