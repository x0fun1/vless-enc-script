// SPDX-License-Identifier: MPL-2.0
// Record framing, counters and rekeying follow Xray-core v26.11.9 common.go.
use crate::crypto::{Aead, HeaderMask, mask_header};
use crate::vision::{Decoder as VisionDecoder, Encoder as VisionEncoder, SharedState};
use anyhow::{Result, ensure};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

type Secret = Arc<Zeroizing<Vec<u8>>>;
pub const RECORD_PAYLOAD: usize = 8192;

// A TLS write can accept the whole batch while the underlying socket is
// blocked. Drain it before waiting for the peer. On raw TCP flush is a no-op.
pub async fn write_flushed(
    socket: &mut (impl AsyncWrite + Unpin + ?Sized),
    bytes: &[u8],
) -> std::io::Result<()> {
    socket.write_all(bytes).await?;
    socket.flush().await
}

fn direct_record_length(header: &[u8; 5]) -> Result<usize> {
    ensure!(
        header[..3] == [23, 3, 3],
        "invalid TLS record header after XTLS Vision Direct transition"
    );
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    ensure!(
        (17..=16640).contains(&length),
        "invalid TLS record length after XTLS Vision Direct transition"
    );
    Ok(length)
}

fn encode_direct_header(mask: &mut Option<HeaderMask>, header: &mut [u8; 5]) -> Result<usize> {
    let length = direct_record_length(header)?;
    mask_header(mask, header);
    Ok(length)
}

fn decode_direct_header(mask: &mut Option<HeaderMask>, header: &mut [u8; 5]) -> Result<usize> {
    mask_header(mask, header);
    direct_record_length(header)
}

pub struct Reader {
    socket: Box<dyn AsyncRead + Unpin + Send>,
    cipher: Aead,
    mask: Option<HeaderMask>,
    secret: Secret,
    buffer: Zeroizing<Vec<u8>>,
    // Plaintext is offset..end. Bytes from next onward are still on the wire,
    // possibly including a partial record or bytes after a Vision transition.
    offset: usize,
    end: usize,
    next: usize,
    vision: Option<VisionDecoder>,
    direct_body_remaining: usize,
}

impl Reader {
    pub fn algorithm(&self) -> crate::crypto::Algorithm {
        self.cipher.algorithm
    }
    pub fn new(
        socket: impl AsyncRead + Unpin + Send + 'static,
        cipher: Aead,
        mask: Option<HeaderMask>,
        secret: Secret,
    ) -> Self {
        Self {
            socket: Box::new(socket),
            cipher,
            mask,
            secret,
            buffer: Zeroizing::new(Vec::new()),
            offset: 0,
            end: 0,
            next: 0,
            vision: None,
            direct_body_remaining: 0,
        }
    }

    pub fn enable_vision(&mut self, uuid: [u8; 16], state: SharedState) -> Result<()> {
        ensure!(self.vision.is_none(), "Vision already enabled");
        self.vision = Some(VisionDecoder::new(uuid, state, true));
        self.decode_vision()
    }

    fn decode_vision(&mut self) -> Result<()> {
        if let Some(vision) = &mut self.vision
            && !vision.finished()
        {
            let decoded = vision.decode(&self.buffer[self.offset..self.end])?;
            self.end = self.offset + decoded.len();
            self.buffer.splice(self.offset..self.next, decoded);
            self.next = self.end;
        }
        Ok(())
    }

    // Read as much as is already available, waiting only for the requested
    // prefix. Compact a partial record only when it needs more bytes.
    async fn fill(&mut self, required: usize) -> Result<bool> {
        let available = self.buffer.len() - self.next;
        if available >= required {
            return Ok(true);
        }
        self.buffer.copy_within(self.next.., 0);
        self.buffer.truncate(available);
        self.next = 0;
        let capacity = if required <= 512 && self.vision.is_none() {
            512
        } else {
            required.max(RECORD_PAYLOAD + 21)
        };
        self.buffer.reserve_exact(capacity - available);
        while self.buffer.len() < required {
            if self.socket.read_buf(&mut *self.buffer).await? == 0 {
                ensure!(self.buffer.is_empty(), "unexpected EOF in record");
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn read_chunk(&mut self, limit: usize) -> Result<&[u8]> {
        while self.offset == self.end {
            let direct = self.vision.as_ref().is_some_and(VisionDecoder::is_direct);
            if direct && (self.mask.is_none() || self.direct_body_remaining > 0) {
                if !self.fill(1).await? {
                    ensure!(
                        self.direct_body_remaining == 0,
                        "unexpected EOF in direct TLS record body"
                    );
                    return Ok(&[]);
                }
                self.offset = self.next;
                self.end = self.buffer.len();
                if self.mask.is_some() {
                    self.end = self.end.min(self.offset + self.direct_body_remaining);
                    self.direct_body_remaining -= self.end - self.offset;
                }
                self.next = self.end;
                break;
            }
            if !self.fill(5).await? {
                if let Some(vision) = &self.vision {
                    vision.finish()?;
                }
                return Ok(&[]);
            }
            let mut header: [u8; 5] = self.buffer[self.next..self.next + 5].try_into()?;
            if direct {
                self.direct_body_remaining = decode_direct_header(&mut self.mask, &mut header)?;
                self.offset = self.next;
                let body = self.next + 5;
                self.buffer[self.offset..body].copy_from_slice(&header);
                self.end = self.buffer.len().min(body + self.direct_body_remaining);
                self.direct_body_remaining -= self.end - body;
                self.next = self.end;
                break;
            }
            mask_header(&mut self.mask, &mut header);
            let length = u16::from_be_bytes([header[3], header[4]]) as usize;
            ensure!(
                header[..3] == [23, 3, 3] && (17..=16640).contains(&length),
                "invalid encrypted record header"
            );
            self.fill(5 + length).await?;
            self.offset = self.next + 5;
            self.next = self.offset + length;
            let data = &mut self.buffer[self.offset..self.next];
            let rekey = if self.cipher.nonce == [255; 12] {
                let mut context = header.to_vec();
                context.extend_from_slice(data);
                Some(Aead::new(&context, &self.secret, self.cipher.algorithm))
            } else {
                None
            };
            self.end = self.offset + self.cipher.open(data, &header, None)?;
            if let Some(cipher) = rekey {
                self.cipher = cipher;
            }
            self.decode_vision()?;
        }
        let start = self.offset;
        self.offset += limit.min(self.end - start);
        Ok(&self.buffer[start..self.offset])
    }

    pub async fn read_some(&mut self, output: &mut [u8]) -> Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        let chunk = self.read_chunk(output.len()).await?;
        let count = chunk.len();
        output[..count].copy_from_slice(chunk);
        Ok(count)
    }

    pub async fn read_exact(&mut self, mut output: &mut [u8]) -> Result<()> {
        while !output.is_empty() {
            let n = self.read_some(output).await?;
            ensure!(n != 0, "unexpected EOF in encrypted payload");
            output = &mut output[n..];
        }
        Ok(())
    }

    pub async fn byte(&mut self) -> Result<u8> {
        let mut b = [0];
        self.read_exact(&mut b).await?;
        Ok(b[0])
    }
    pub async fn u16(&mut self) -> Result<u16> {
        let mut b = [0; 2];
        self.read_exact(&mut b).await?;
        Ok(u16::from_be_bytes(b))
    }
}

pub struct Writer {
    socket: Box<dyn AsyncWrite + Unpin + Send>,
    cipher: Aead,
    mask: Option<HeaderMask>,
    secret: Secret,
    buffer: Zeroizing<Vec<u8>>,
    vision: Option<VisionEncoder>,
    direct_header: [u8; 5],
    direct_header_len: usize,
    direct_body_remaining: usize,
}

impl Writer {
    pub fn new(
        socket: impl AsyncWrite + Unpin + Send + 'static,
        cipher: Aead,
        mask: Option<HeaderMask>,
        secret: Secret,
    ) -> Self {
        Self {
            socket: Box::new(socket),
            cipher,
            mask,
            secret,
            buffer: Zeroizing::new(Vec::new()),
            vision: None,
            direct_header: [0; 5],
            direct_header_len: 0,
            direct_body_remaining: 0,
        }
    }

    pub fn enable_vision(&mut self, uuid: [u8; 16], state: SharedState) -> Result<()> {
        ensure!(self.vision.is_none(), "Vision already enabled");
        self.vision = Some(VisionEncoder::new(uuid, state, false));
        Ok(())
    }

    pub async fn write_response_header(&mut self) -> Result<()> {
        self.write_encrypted(&[0, 0]).await
    }

    async fn write_direct(&mut self, payload: &[u8]) -> Result<()> {
        if self.mask.is_none() {
            write_flushed(&mut *self.socket, payload).await?;
            return Ok(());
        }
        let output = &mut self.buffer;
        output.clear();
        output.reserve_exact(payload.len() + 5);
        let mut position = 0;
        while position < payload.len() {
            if self.direct_body_remaining > 0 {
                let n = (payload.len() - position).min(self.direct_body_remaining);
                output.extend_from_slice(&payload[position..position + n]);
                self.direct_body_remaining -= n;
                position += n;
                continue;
            }
            let take = (5 - self.direct_header_len).min(payload.len() - position);
            self.direct_header[self.direct_header_len..self.direct_header_len + take]
                .copy_from_slice(&payload[position..position + take]);
            self.direct_header_len += take;
            position += take;
            if self.direct_header_len < 5 {
                break;
            }
            self.direct_body_remaining =
                encode_direct_header(&mut self.mask, &mut self.direct_header)?;
            output.extend_from_slice(&self.direct_header);
            self.direct_header_len = 0;
        }
        if !output.is_empty() {
            write_flushed(&mut *self.socket, output).await?;
        }
        Ok(())
    }

    pub async fn write_all(&mut self, payload: &[u8]) -> Result<()> {
        if let Some(vision) = self.vision.as_mut() {
            if vision.is_direct() {
                self.write_direct(payload).await?;
                return Ok(());
            }
            if !vision.finished() {
                let encoded = vision.encode(payload);
                return self.write_encrypted(&encoded).await;
            }
        }
        self.write_encrypted(payload).await
    }

    async fn write_encrypted(&mut self, payload: &[u8]) -> Result<()> {
        for batch in payload.chunks(4 * RECORD_PAYLOAD) {
            self.buffer.clear();
            let chunks = batch.chunks(RECORD_PAYLOAD);
            self.buffer.reserve_exact(batch.len() + 21 * chunks.len());
            for chunk in chunks {
                let offset = self.buffer.len();
                let length = (chunk.len() + 16) as u16;
                let mut header = [23, 3, 3, (length >> 8) as u8, length as u8];
                self.buffer.extend_from_slice(&header);
                self.buffer.extend_from_slice(chunk);
                let rekey = self.cipher.nonce == [255; 12];
                self.cipher
                    .seal(&mut self.buffer, offset + 5, &header, None)?;
                if rekey {
                    self.cipher =
                        Aead::new(&self.buffer[offset..], &self.secret, self.cipher.algorithm);
                }
                mask_header(&mut self.mask, &mut header);
                self.buffer[offset..offset + 5].copy_from_slice(&header);
            }
            write_flushed(&mut *self.socket, &self.buffer).await?;
        }
        Ok(())
    }

    pub async fn shutdown(&mut self) -> Result<()> {
        self.socket.shutdown().await?;
        ensure!(
            self.direct_header_len == 0 && self.direct_body_remaining == 0,
            "unexpected EOF in outgoing direct TLS record"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::Limits,
        crypto::{Algorithm, derive_key, header_mask},
        forward::{self, Target},
        vision::{Decoder as VisionDecoder, Encoder as VisionEncoder, SharedState},
    };
    use proptest::prelude::*;
    use tokio::{
        net::{TcpListener, TcpStream},
        time::{Duration, timeout},
    };

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]
        #[test]
        fn encrypted_stream_preserves_bytes_across_record_nonce_and_io_boundaries(
            payload in prop::collection::vec(any::<u8>(), 1..70000),
            write_size in 1usize..20000, read_size in 1usize..10000,
            chacha in any::<bool>(), masked in any::<bool>(),
            nonce_distance in 0u128..6,
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let algorithm = if chacha {
                    Algorithm::ChaCha
                } else {
                    Algorithm::Aes
                };
                let (_, mut client, mut server, _) = pair(algorithm).await;
                let nonce = (((1u128 << 96) - 1) - nonce_distance).to_be_bytes();
                client.cipher.nonce.copy_from_slice(&nonce[4..]);
                server.cipher.nonce.copy_from_slice(&nonce[4..]);
                if masked {
                    client.mask = Some(header_mask(&[42; 32], &[43; 16]));
                    server.mask = Some(header_mask(&[42; 32], &[43; 16]));
                }
                let sending = async {
                    for chunk in payload.chunks(write_size) {
                        client.write_all(chunk).await.unwrap();
                    }
                    client.shutdown().await.unwrap();
                };
                let receiving = async {
                    let mut output = vec![0; payload.len()];
                    for chunk in output.chunks_mut(read_size) {
                        server.read_exact(chunk).await.unwrap();
                    }
                    assert_eq!(output, payload);
                    assert_eq!(server.read_some(&mut [0; 1]).await.unwrap(), 0);
                };
                tokio::time::timeout(Duration::from_secs(5), async {
                    tokio::join!(sending, receiving);
                })
                .await
                .unwrap();
            });
        }

        #[test]
        fn direct_masked_records_reject_every_truncated_body(
            body in prop::collection::vec(any::<u8>(), 17..256), cut in any::<usize>(), chunk in 1usize..15,
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (_, mut client, mut server, _, _, _) = vision_direct_pair().await;
                let mut record = vec![23, 3, 3];
                record.extend_from_slice(&(body.len() as u16).to_be_bytes());
                record.extend_from_slice(&body);
                let end = 5 + cut % body.len();
                for bytes in record[..end].chunks(chunk) {
                    client.write_all(bytes).await.unwrap();
                }
                assert!(client.shutdown().await.is_err());
                let mut buffer = vec![0; record.len()];
                assert!(server.read_exact(&mut buffer).await.is_err());
            });
        }

        #[test]
        fn mux_completion_preserves_a_partially_consumed_next_frame(
            payload in prop::collection::vec(any::<u8>(), 1..65), cut in any::<usize>(),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (mut client_reader, mut client_writer, mut server_reader, server_writer) =
                    pair(Algorithm::Aes).await;
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let port = listener.local_addr().unwrap().port();
                let make_frame = |id: u16, data: Option<&[u8]>| {
                    let mut frame = vec![
                        0,
                        12,
                        (id >> 8) as u8,
                        id as u8,
                        1,
                        u8::from(data.is_some()),
                        1,
                    ];
                    frame.extend_from_slice(&port.to_be_bytes());
                    frame.extend_from_slice(&[1, 127, 0, 0, 1]);
                    if let Some(data) = data {
                        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
                        frame.extend_from_slice(data);
                    }
                    frame
                };
                let first = make_frame(17, None);
                let second = make_frame(18, Some(&payload));
                let prefix = 1 + cut % (second.len() - 1);
                let progress = Arc::new(tokio::sync::Notify::new());
                let socket = std::mem::replace(&mut server_reader.socket, Box::new(tokio::io::empty()));
                server_reader.socket = Box::new(PendingAfterRead {
                    socket,
                    consumed: 0,
                    threshold: first.len() + prefix + 2 * 21,
                    pending: progress.clone(),
                });
                let (close_first, finish_first) = tokio::sync::oneshot::channel();
                let destination = async {
                    let (first_socket, _) = listener.accept().await.unwrap();
                    finish_first.await.unwrap();
                    drop(first_socket);
                    let (mut second_socket, _) = listener.accept().await.unwrap();
                    let mut received = vec![0; payload.len()];
                    second_socket.read_exact(&mut received).await.unwrap();
                    assert_eq!(received, payload);
                    second_socket.write_all(b"ack").await.unwrap();
                };
                let limits = Limits {
                    allow_private_destinations: true,
                    ..Limits::default()
                };
                let forwarding = crate::mux::serve(
                    server_reader,
                    server_writer,
                    &limits,
                    Arc::new(tokio::sync::Semaphore::new(2)),
                    None,
                );
                let client = async {
                    client_writer.write_all(&first).await.unwrap();
                    client_reader.read_exact(&mut [0; 2]).await.unwrap();
                    client_writer.write_all(&second[..prefix]).await.unwrap();
                    // The next frame is suspended after consuming the entire
                    // prefix before stream 17 is permitted to complete.
                    progress.notified().await;
                    close_first.send(()).unwrap();
                    let mut end = [0; 6];
                    client_reader.read_exact(&mut end).await.unwrap();
                    assert_eq!(end, [0, 4, 0, 17, 3, 0]);
                    tokio::task::yield_now().await;
                    client_writer.write_all(&second[prefix..]).await.unwrap();
                    let mut frame = [0; 11];
                    client_reader.read_exact(&mut frame).await.unwrap();
                    assert_eq!(&frame[..8], &[0, 4, 0, 18, 2, 1, 0, 3]);
                    assert_eq!(&frame[8..], b"ack");
                    client_writer.shutdown().await.unwrap();
                };
                timeout(Duration::from_secs(5), async {
                    let (_, result, _) = tokio::join!(destination, forwarding, client);
                    result.unwrap();
                })
                .await
                .unwrap();
            });
        }
    }

    struct PendingAfterRead {
        socket: Box<dyn AsyncRead + Unpin + Send>,
        consumed: usize,
        threshold: usize,
        pending: Arc<tokio::sync::Notify>,
    }

    impl AsyncRead for PendingAfterRead {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            context: &mut std::task::Context<'_>,
            buffer: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let before = buffer.filled().len();
            let result = std::pin::Pin::new(&mut self.socket).poll_read(context, buffer);
            self.consumed += buffer.filled().len() - before;
            if result.is_pending() && self.consumed >= self.threshold {
                self.pending.notify_one();
            }
            result
        }
    }

    async fn pair(algorithm: Algorithm) -> (Reader, Writer, Reader, Writer) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        client.set_nodelay(true).unwrap();
        server.set_nodelay(true).unwrap();
        let secret = Arc::new(Zeroizing::new(vec![47; 96]));
        let (cr, cw) = client.into_split();
        let (sr, sw) = server.into_split();
        (
            Reader::new(
                cr,
                Aead::new(b"DOWN", &secret, algorithm),
                None,
                secret.clone(),
            ),
            Writer::new(
                cw,
                Aead::new(b"UP", &secret, algorithm),
                None,
                secret.clone(),
            ),
            Reader::new(
                sr,
                Aead::new(b"UP", &secret, algorithm),
                None,
                secret.clone(),
            ),
            Writer::new(sw, Aead::new(b"DOWN", &secret, algorithm), None, secret),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_response_header_is_bounded_by_idle_timeout() {
        let (blocked, _peer) = tokio::io::duplex(1);
        let secret = Arc::new(Zeroizing::new(vec![47; 96]));
        let mut writer = Writer::new(
            blocked,
            Aead::new(b"DOWN", &secret, Algorithm::Aes),
            None,
            secret,
        );
        let limits = Limits {
            idle_timeout_secs: 1,
            ..Limits::default()
        };
        let start = tokio::time::Instant::now();
        let result = forward::start_forwarding(&mut writer, &limits).await;
        assert!(
            result
                .err()
                .unwrap()
                .to_string()
                .contains("response header write timeout")
        );
        assert_eq!(start.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn buffered_transport_delivers_header_and_tail_without_a_followup_write() {
        let (mut reader, _, _, mut writer) = pair(Algorithm::Aes).await;
        writer.socket = Box::new(tokio::io::BufWriter::new(writer.socket));
        writer.write_response_header().await.unwrap();
        let mut header = [1; 2];
        timeout(Duration::from_secs(1), reader.read_exact(&mut header))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(header, [0, 0]);
        writer.write_all(b"last packet").await.unwrap();
        let mut bytes = [0; 11];
        timeout(Duration::from_secs(1), reader.read_exact(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes, b"last packet");
    }

    async fn vision_direct_pair() -> (Reader, Writer, Reader, Writer, SharedState, SharedState) {
        let (mut client_reader, mut client_writer, mut server_reader, mut server_writer) =
            pair(Algorithm::Aes).await;
        let uuid = [0x31; 16];
        let client_state = SharedState::new();
        let server_state = SharedState::new();

        let up_key = [0x41; 32];
        let up_iv = [0x11; 16];
        client_writer.mask = Some(header_mask(&up_key, &up_iv));
        server_reader.mask = Some(header_mask(&up_key, &up_iv));
        let down_key = [0x52; 32];
        let down_iv = [0x22; 16];
        server_writer.mask = Some(header_mask(&down_key, &down_iv));
        client_reader.mask = Some(header_mask(&down_key, &down_iv));

        client_writer.vision = Some(VisionEncoder::new(uuid, client_state.clone(), true));
        client_reader.vision = Some(VisionDecoder::new(uuid, client_state.clone(), false));
        server_reader
            .enable_vision(uuid, server_state.clone())
            .unwrap();
        server_writer
            .enable_vision(uuid, server_state.clone())
            .unwrap();

        let client_hello = [22, 3, 1, 0, 4, 1, 0, 0, 0];
        client_writer.write_all(&client_hello).await.unwrap();
        let mut received_client_hello = vec![0; client_hello.len()];
        server_reader
            .read_exact(&mut received_client_hello)
            .await
            .unwrap();
        assert_eq!(received_client_hello, client_hello);

        let mut server_hello = vec![0; 86];
        server_hello[..6].copy_from_slice(&[22, 3, 3, 0, 81, 2]);
        server_hello[43] = 32;
        server_hello[76..78].copy_from_slice(&0x1301u16.to_be_bytes());
        server_hello[80..86].copy_from_slice(&[0, 0x2b, 0, 2, 3, 4]);
        server_writer.write_all(&server_hello).await.unwrap();
        let mut received_server_hello = vec![0; server_hello.len()];
        client_reader
            .read_exact(&mut received_server_hello)
            .await
            .unwrap();
        assert_eq!(received_server_hello, server_hello);

        let app_record = |byte| {
            let mut record = vec![23, 3, 3, 0, 17];
            record.extend([byte; 17]);
            record
        };
        let client_direct = app_record(0xa1);
        client_writer.write_all(&client_direct).await.unwrap();
        let mut received = vec![0; client_direct.len()];
        server_reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, client_direct);
        assert_eq!(server_state.direct_uplink(), 1);

        let server_direct = app_record(0xb2);
        server_writer.write_all(&server_direct).await.unwrap();
        let mut received = vec![0; server_direct.len()];
        client_reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, server_direct);
        assert_eq!(client_state.direct_downlink(), 1);

        (
            client_reader,
            client_writer,
            server_reader,
            server_writer,
            client_state,
            server_state,
        )
    }

    #[test]
    fn raw_context_kdf_matches_upstream_across_chunk_boundaries() {
        for size in [0, 16, 63, 64, 65, 1023, 1024, 1025, 1216, 16384, 16645] {
            let context = "x".repeat(size);
            let material = [43; 96];
            assert_eq!(
                *derive_key(context.as_bytes(), &material),
                blake3::derive_key(&context, &material)
            );
        }
    }

    #[test]
    fn random_appearance_direct_header_masks_and_unmasks_roundtrip() {
        use crate::crypto::header_mask;

        let header = [23, 3, 3, 0, 32];
        let key = [0x7b; 32];
        let iv = [0x31; 16];
        let mut encoder = Some(header_mask(&key, &iv));
        let mut wire = header;
        assert_eq!(encode_direct_header(&mut encoder, &mut wire).unwrap(), 32);
        assert_ne!(wire, header);

        let mut decoder = Some(header_mask(&key, &iv));
        assert_eq!(decode_direct_header(&mut decoder, &mut wire).unwrap(), 32);
        assert_eq!(wire, header);
    }

    #[test]
    fn direct_tls_record_header_rejects_invalid_type_and_length() {
        assert!(direct_record_length(&[22, 3, 3, 0, 32]).is_err());
        assert!(direct_record_length(&[23, 3, 3, 0, 16]).is_err());
        assert!(direct_record_length(&[23, 3, 3, 0x41, 1]).is_err());
    }

    #[tokio::test]
    async fn vision_direct_random_masking_handles_fragmented_headers_both_ways() {
        let (mut client_reader, mut client_writer, mut server_reader, mut server_writer, _, _) =
            vision_direct_pair().await;
        let make_record = |byte| {
            let mut record = vec![23, 3, 3, 0, 17];
            record.extend([byte; 17]);
            record
        };

        let uplink = make_record(0xc3);
        client_writer.write_all(&uplink[..2]).await.unwrap();
        client_writer.write_all(&uplink[2..4]).await.unwrap();
        client_writer.write_all(&uplink[4..5]).await.unwrap();
        client_writer.write_all(&uplink[5..8]).await.unwrap();
        client_writer.write_all(&uplink[8..]).await.unwrap();
        let mut received = vec![0; uplink.len()];
        server_reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, uplink);

        let downlink = make_record(0xd4);
        server_writer.write_all(&downlink[..1]).await.unwrap();
        server_writer.write_all(&downlink[1..3]).await.unwrap();
        server_writer.write_all(&downlink[3..5]).await.unwrap();
        server_writer.write_all(&downlink[5..12]).await.unwrap();
        server_writer.write_all(&downlink[12..]).await.unwrap();
        let mut received = vec![0; downlink.len()];
        client_reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, downlink);
    }

    #[tokio::test]
    async fn vision_direct_small_records_do_not_wait_for_the_next_record() {
        let (mut client_reader, mut client_writer, mut server_reader, mut server_writer, _, _) =
            vision_direct_pair().await;
        server_writer.socket = Box::new(tokio::io::BufWriter::new(server_writer.socket));
        let mut record = vec![23, 3, 3, 0, 17];
        record.extend([0xcc; 17]);
        client_writer.write_all(&record).await.unwrap();
        let mut received = [0; 1024];
        timeout(Duration::from_secs(1), async {
            let mut n = 0;
            while n < record.len() {
                let read = server_reader.read_some(&mut received[n..]).await.unwrap();
                assert_ne!(read, 0);
                n += read;
            }
            assert_eq!(&received[..n], record);
        })
        .await
        .expect("uplink waited for another record");

        server_writer.write_all(&record).await.unwrap();
        timeout(Duration::from_secs(1), async {
            let mut n = 0;
            while n < record.len() {
                let read = client_reader.read_some(&mut received[n..]).await.unwrap();
                assert_ne!(read, 0);
                n += read;
            }
            assert_eq!(&received[..n], record);
        })
        .await
        .expect("downlink waited for another record");
    }

    #[tokio::test]
    async fn vision_direct_clean_half_close_is_eof_only_at_record_boundary() {
        let (mut client_reader, mut client_writer, mut server_reader, mut server_writer, _, _) =
            vision_direct_pair().await;
        client_writer.shutdown().await.unwrap();
        server_writer.shutdown().await.unwrap();
        let mut byte = [0];
        assert_eq!(server_reader.read_some(&mut byte).await.unwrap(), 0);
        assert_eq!(client_reader.read_some(&mut byte).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn vision_direct_truncated_bodies_are_errors_in_both_directions() {
        let (mut client_reader, mut client_writer, mut server_reader, mut server_writer, _, _) =
            vision_direct_pair().await;
        let truncated = [23, 3, 3, 0, 17, 1, 2, 3];
        client_writer.write_all(&truncated).await.unwrap();
        server_writer.write_all(&truncated).await.unwrap();
        assert!(client_writer.shutdown().await.is_err());
        assert!(server_writer.shutdown().await.is_err());

        let mut uplink = [0; 22];
        let mut downlink = [0; 22];
        let (uplink_result, downlink_result) = tokio::join!(
            server_reader.read_exact(&mut uplink),
            client_reader.read_exact(&mut downlink),
        );
        assert!(
            uplink_result
                .unwrap_err()
                .to_string()
                .contains("unexpected EOF in direct TLS record body")
        );
        assert!(
            downlink_result
                .unwrap_err()
                .to_string()
                .contains("unexpected EOF in direct TLS record body")
        );
    }

    #[tokio::test]
    async fn vision_direct_writer_reports_a_buffered_truncated_header() {
        let (_, mut client_writer, _, _, _, _) = vision_direct_pair().await;
        client_writer.write_all(&[23, 3]).await.unwrap();
        assert!(
            client_writer
                .shutdown()
                .await
                .unwrap_err()
                .to_string()
                .contains("unexpected EOF in outgoing direct TLS record")
        );
    }

    #[tokio::test]
    async fn vision_direct_truncated_header_is_not_clean_eof() {
        let (_, mut client_writer, mut server_reader, _, _, _) = vision_direct_pair().await;
        client_writer.socket.write_all(&[23, 3]).await.unwrap();
        client_writer.shutdown().await.unwrap();
        assert!(server_reader.read_some(&mut [0; 1]).await.is_err());
    }

    #[tokio::test]
    async fn encrypted_vision_frames_reject_truncated_eof() {
        let uuid = [0x42; 16];
        let mut frame = uuid.to_vec();
        frame.extend_from_slice(&[1, 0, 2, 0, 3, 0xaa, 0xbb, 0, 0, 0]);
        for length in [1, 15, 16, 20, 21, 22, 23, 25, 26] {
            let (_, mut client, mut server, _) = pair(Algorithm::Aes).await;
            server.enable_vision(uuid, SharedState::new()).unwrap();
            client.write_all(&frame[..length]).await.unwrap();
            client.shutdown().await.unwrap();
            let mut output = [0; 8];
            let eof = loop {
                match server.read_some(&mut output).await {
                    Ok(0) => break Ok(()),
                    Ok(_) => {}
                    Err(error) => break Err(error),
                }
            };
            if length == frame.len() {
                eof.unwrap();
            } else {
                assert!(
                    eof.unwrap_err()
                        .to_string()
                        .contains("unexpected EOF in XTLS Vision frame"),
                    "accepted {length}-byte prefix"
                );
            }
        }
    }

    #[tokio::test]
    async fn multi_record_payload_and_partial_reads() {
        for algorithm in [Algorithm::Aes, Algorithm::ChaCha] {
            let (_, mut client, mut server, _) = pair(algorithm).await;
            let payload: Vec<_> = (0..131071).map(|n| n as u8).collect();
            let sending = client.write_all(&payload);
            let receiving = async {
                let mut output = vec![0; payload.len()];
                for slice in output.chunks_mut(37) {
                    server.read_exact(slice).await.unwrap();
                }
                assert_eq!(output, payload);
            };
            let (sent, _) = tokio::join!(sending, receiving);
            sent.unwrap();
        }
    }

    #[tokio::test]
    async fn nonce_wrap_rekeys_from_authenticated_record() {
        for algorithm in [Algorithm::Aes, Algorithm::ChaCha] {
            let (_, mut client, mut server, _) = pair(algorithm).await;
            client.cipher.nonce = [255; 12];
            server.cipher.nonce = [255; 12];
            for _ in 0..2 {
                client.write_all(b"rekey test").await.unwrap();
                let mut output = [0; 10];
                server.read_exact(&mut output).await.unwrap();
                assert_eq!(&output, b"rekey test");
            }
        }
    }

    #[tokio::test]
    async fn coalesced_request_vision_and_direct_data_survive_read_ahead() {
        let uuid = [0x33; 16];
        let secret = Arc::new(Zeroizing::new(vec![0x42; 96]));
        for masked in [false, true] {
            let mask = || masked.then(|| header_mask(&[7; 32], &[9; 16]));
            let mut sender_mask = mask();
            let cipher = || Aead::new(b"UP", &secret, Algorithm::Aes);
            let mut sender = cipher();
            let mut wire = Vec::new();
            // The request ends part way through the first encrypted record.
            let mut first = vec![0x01];
            first.extend_from_slice(&uuid[..8]);
            let mut second = uuid[8..].to_vec();
            second.extend_from_slice(&[2, 0, 1, 0, 1, 0xab, 0]);
            for mut body in [first, second] {
                let mut header = [23, 3, 3, 0, (body.len() + 16) as u8];
                sender.seal(&mut body, 0, &header, None).unwrap();
                mask_header(&mut sender_mask, &mut header);
                wire.extend_from_slice(&header);
                wire.extend_from_slice(&body);
            }
            let mut raw = [23, 3, 3, 0, 17];
            mask_header(&mut sender_mask, &mut raw);
            wire.extend_from_slice(&raw);
            wire.extend([0xcd; 17]);
            let mut reader =
                Reader::new(std::io::Cursor::new(wire), cipher(), mask(), secret.clone());
            assert_eq!(reader.byte().await.unwrap(), 1);
            reader.enable_vision(uuid, SharedState::new()).unwrap();
            let mut received = [0; 23];
            reader.read_exact(&mut received).await.unwrap();
            assert_eq!(&received[..6], &[0xab, 23, 3, 3, 0, 17]);
            assert_eq!(&received[6..], &[0xcd; 17]);
            assert!(reader.read_chunk(usize::MAX).await.unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn tiny_streams_keep_small_buffers_and_accept_maximum_record() {
        let (_, mut writer, mut reader, _) = pair(Algorithm::Aes).await;
        writer.write_all(b"x").await.unwrap();
        assert_eq!(reader.byte().await.unwrap(), b'x');
        assert!(reader.buffer.capacity() < RECORD_PAYLOAD);
        assert!(writer.buffer.capacity() < RECORD_PAYLOAD);
        let header = [23, 3, 3, 0x41, 0];
        let mut body = vec![0x42; 16640 - 16];
        writer.cipher.seal(&mut body, 0, &header, None).unwrap();
        writer.socket.write_all(&header).await.unwrap();
        writer.socket.write_all(&body).await.unwrap();
        let plain = reader.read_chunk(usize::MAX).await.unwrap();
        assert_eq!(plain, &[0x42; 16640 - 16]);
    }

    #[tokio::test]
    async fn invalid_header_is_rejected() {
        let (_, mut client, mut server, _) = pair(Algorithm::Aes).await;
        client.socket.write_all(&[0, 0, 0, 255, 255]).await.unwrap();
        let error = server.read_some(&mut [0; 1]).await.unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid encrypted record header")
        );
    }

    #[tokio::test]
    async fn altered_ciphertext_is_rejected() {
        let (_, mut client, mut server, _) = pair(Algorithm::Aes).await;
        let header = [23, 3, 3, 0, 17];
        let mut payload = vec![1];
        client.cipher.seal(&mut payload, 0, &header, None).unwrap();
        payload[0] ^= 1;
        client.socket.write_all(&header).await.unwrap();
        client.socket.write_all(&payload).await.unwrap();
        assert!(server.read_some(&mut [0; 1]).await.is_err());
    }

    fn mux_open(id: u8, port: u16, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0, 12, 0, id, 1, 1, 1];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&[1, 127, 0, 0, 1]);
        frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
        frame.extend_from_slice(data);
        frame
    }

    #[tokio::test]
    async fn oversized_xudp_reply_cannot_break_the_shared_carrier() {
        let (mut reader, mut writer, server_read, server_write) = pair(Algorithm::Aes).await;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = socket.local_addr().unwrap().port();
        let limits = Limits {
            allow_private_destinations: true,
            ..Limits::default()
        };
        let budget = Arc::new(tokio::sync::Semaphore::new(2));
        let server = crate::mux::serve(server_read, server_write, &limits, budget, None);
        let client = async {
            let mut open = mux_open(1, port, b"query");
            open[6] = 2;
            writer.write_all(&open).await.unwrap();
            let mut question = [0; 5];
            let (_, peer) = socket.recv_from(&mut question).await.unwrap();
            assert_eq!(&question, b"query");
            reader.read_exact(&mut [0; 2]).await.unwrap();
            socket.send_to(&[1; 8193], peer).await.unwrap();
            socket.send_to(&[2; 8192], peer).await.unwrap();
            let mut header = [0; 16];
            reader.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[..7], &[0, 12, 0, 1, 2, 1, 2]);
            assert_eq!(&header[14..], &8192u16.to_be_bytes());
            let mut data = vec![0; 8192];
            reader.read_exact(&mut data).await.unwrap();
            assert!(data.iter().all(|&b| b == 2));
            writer.write_all(&[0, 4, 0, 1, 3, 0]).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            let (result, _) = tokio::join!(server, client);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_bad_destination_and_id_replacement_preserve_other_streams() {
        let (mut reader, mut writer, server_read, server_write) = pair(Algorithm::Aes).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = Limits {
            allow_private_destinations: true,
            ..Limits::default()
        };
        let budget = Arc::new(tokio::sync::Semaphore::new(4));
        let server = crate::mux::serve(server_read, server_write, &limits, budget.clone(), None);
        let client = async {
            writer.write_all(&mux_open(1, port, b"a")).await.unwrap();
            let (mut first, _) = listener.accept().await.unwrap();
            reader.read_exact(&mut [0; 2]).await.unwrap();
            let mut one = [0; 1];
            first.read_exact(&mut one).await.unwrap();
            assert_eq!(&one, b"a");
            writer.write_all(&mux_open(2, port, b"b")).await.unwrap();
            let (mut old, _) = listener.accept().await.unwrap();
            old.read_exact(&mut one).await.unwrap();
            assert_eq!(&one, b"b");
            // A complete but invalid destination and body must not consume
            // the next frame. Replacing ID 2 must not tear down ID 1.
            let mut burst = mux_open(3, 0, b"discard");
            burst.extend(mux_open(2, port, b"c"));
            burst.extend_from_slice(&[0, 4, 0, 1, 2, 1, 0, 1, b'd']);
            writer.write_all(&burst).await.unwrap();
            let mut rejected = [0; 6];
            reader.read_exact(&mut rejected).await.unwrap();
            assert_eq!(rejected, [0, 4, 0, 3, 3, 2]);
            let (mut new, _) = listener.accept().await.unwrap();
            new.read_exact(&mut one).await.unwrap();
            assert_eq!(&one, b"c");
            first.read_exact(&mut one).await.unwrap();
            assert_eq!(&one, b"d");
            for (id, mut socket) in [(1, first), (2, new)] {
                socket.write_all(&[id]).await.unwrap();
                let mut reply = [0; 9];
                reader.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, [0, 4, 0, id, 2, 1, 0, 1, id]);
                writer.write_all(&[0, 4, 0, id, 3, 0]).await.unwrap();
            }
            writer.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            let (result, _) = tokio::join!(server, client);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(budget.available_permits(), 4);
    }

    #[tokio::test]
    async fn mux_clean_end_does_not_discard_the_final_upload() {
        let (mut reader, mut writer, server_read, server_write) = pair(Algorithm::ChaCha).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = Limits {
            allow_private_destinations: true,
            ..Limits::default()
        };
        let server = crate::mux::serve(
            server_read,
            server_write,
            &limits,
            Arc::new(tokio::sync::Semaphore::new(2)),
            None,
        );
        let client = async {
            let mut burst = mux_open(1, port, b"first");
            burst.extend_from_slice(&[0, 4, 0, 1, 2, 1, 0, 4, b'l', b'a', b's', b't']);
            burst.extend_from_slice(&[0, 4, 0, 1, 3, 0]);
            writer.write_all(&burst).await.unwrap();
            reader.read_exact(&mut [0; 2]).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut data = Vec::new();
            socket.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, b"firstlast");
            writer.shutdown().await.unwrap();
            assert!(reader.read_chunk(1).await.unwrap().is_empty());
        };
        timeout(Duration::from_secs(3), async {
            let (result, _) = tokio::join!(server, client);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_tcp_pool_keeps_an_empty_carrier_reusable() {
        let (mut reader, mut writer, server_read, server_write) = pair(Algorithm::Aes).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = Limits {
            allow_private_destinations: true,
            mux_keepalive_secs: 1,
            ..Limits::default()
        };
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let server = crate::mux::serve(server_read, server_write, &limits, budget, None);
        let client = async {
            writer.write_all(&mux_open(1, port, b"a")).await.unwrap();
            let (mut first, _) = listener.accept().await.unwrap();
            reader.read_exact(&mut [0; 2]).await.unwrap();
            writer.write_all(&[0, 4, 0, 1, 3, 0]).await.unwrap();
            let mut bytes = Vec::new();
            first.read_to_end(&mut bytes).await.unwrap();
            assert_eq!(bytes, b"a");
            let mut ping = [0; 6];
            reader.read_exact(&mut ping).await.unwrap();
            assert_eq!(ping, [0, 4, 0, 0, 4, 0]);
            writer.write_all(&mux_open(2, port, b"b")).await.unwrap();
            let (mut second, _) = listener.accept().await.unwrap();
            let mut data = [0];
            second.read_exact(&mut data).await.unwrap();
            assert_eq!(data, [b'b']);
            writer.write_all(&[0, 4, 0, 2, 3, 0]).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        timeout(Duration::from_secs(5), async {
            let (result, _) = tokio::join!(server, client);
            result.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_keepalive_preserves_partial_frame_but_not_application_idle() {
        let (mut reader, mut writer, server_read, server_write) = pair(Algorithm::Aes).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let limits = Limits {
            allow_private_destinations: true,
            mux_keepalive_secs: 1,
            idle_timeout_secs: 3,
            ..Limits::default()
        };
        let server = crate::mux::serve(
            server_read,
            server_write,
            &limits,
            Arc::new(tokio::sync::Semaphore::new(1)),
            None,
        );
        let client = async {
            let mut burst = mux_open(1, port, b"a");
            burst.extend_from_slice(&[0, 4, 0]);
            writer.write_all(&burst).await.unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            reader.read_exact(&mut [0; 2]).await.unwrap();
            let mut ping = [0; 6];
            reader.read_exact(&mut ping).await.unwrap();
            assert_eq!(ping, [0, 4, 0, 0, 4, 0]);
            writer.write_all(&[1, 2, 1, 0, 1, b'b']).await.unwrap();
            let mut bytes = [0; 2];
            socket.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ab");
            // Keep both sockets alive beyond the application timeout.
            let mut buffer = [0; 1];
            let _ = socket.read(&mut buffer).await;
        };
        timeout(Duration::from_secs(7), async {
            let (result, _) = tokio::join!(server, client);
            assert!(result.unwrap_err().to_string().contains("idle timeout"));
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mux_transport_fin_drains_queued_upload_and_delayed_response() {
        let (mut client_reader, mut client_writer, server_reader, server_writer) =
            pair(Algorithm::Aes).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut frame = vec![0, 12, 0, 17, 1, 1, 1];
        frame.extend_from_slice(&port.to_be_bytes());
        frame.extend_from_slice(&[1, 127, 0, 0, 1, 0, 2, 1, 2]);
        let destination = async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut upload = vec![];
            socket.read_to_end(&mut upload).await.unwrap();
            assert_eq!(upload, [1, 2]);
            socket.write_all(b"ack").await.unwrap();
        };
        let limits = Limits {
            allow_private_destinations: true,
            half_close_timeout_secs: 1,
            ..Limits::default()
        };
        let budget = Arc::new(tokio::sync::Semaphore::new(1));
        let forwarding =
            crate::mux::serve(server_reader, server_writer, &limits, budget.clone(), None);
        let client = async {
            client_writer.write_all(&frame).await.unwrap();
            client_writer.shutdown().await.unwrap();
            let mut header = [1; 2];
            client_reader.read_exact(&mut header).await.unwrap();
            assert_eq!(header, [0, 0]);
            let mut data = Vec::new();
            loop {
                let mut meta = [0; 6];
                client_reader.read_exact(&mut meta).await.unwrap();
                if meta == [0, 4, 0, 17, 3, 0] {
                    break;
                }
                assert_eq!(meta, [0, 4, 0, 17, 2, 1]);
                let n = client_reader.u16().await.unwrap() as usize;
                let mut payload = vec![0; n];
                client_reader.read_exact(&mut payload).await.unwrap();
                data.extend(payload);
            }
            assert_eq!(data, b"ack");
            assert!(client_reader.read_chunk(1).await.unwrap().is_empty());
        };
        timeout(Duration::from_secs(3), async {
            let (_, result, _) = tokio::join!(destination, forwarding, client);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(budget.available_permits(), 1);
    }

    #[tokio::test]
    async fn upload_half_close_preserves_delayed_downlink() {
        let (mut client_reader, mut client_writer, server_reader, server_writer) =
            pair(Algorithm::Aes).await;
        let target = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = target.local_addr().unwrap();
        let destination = async {
            let (mut socket, _) = target.accept().await.unwrap();
            let mut upload = Vec::new();
            socket.read_to_end(&mut upload).await.unwrap();
            assert_eq!(&upload, b"upload");
            tokio::time::sleep(Duration::from_millis(650)).await;
            socket.write_all(b"delayed ").await.unwrap();
            tokio::time::sleep(Duration::from_millis(650)).await;
            socket.write_all(b"response").await.unwrap();
            socket.shutdown().await.unwrap();
        };
        let limits = Limits {
            allow_private_destinations: true,
            half_close_timeout_secs: 1,
            ..Limits::default()
        };
        let forwarding = forward::tcp(
            server_reader,
            server_writer,
            Target::Address(address),
            &limits,
            None,
        );
        let client = async {
            client_writer.write_all(b"upload").await.unwrap();
            client_writer.shutdown().await.unwrap();
            let mut response = Vec::new();
            let mut scratch = [0; 32];
            loop {
                let n = client_reader.read_some(&mut scratch).await.unwrap();
                if n == 0 {
                    break;
                }
                response.extend_from_slice(&scratch[..n]);
            }
            assert_eq!(&response, b"\0\0delayed response");
        };
        timeout(Duration::from_secs(3), async {
            let (_, forwarded, _) = tokio::join!(destination, forwarding, client);
            forwarded.unwrap();
        })
        .await
        .unwrap();
    }
}
