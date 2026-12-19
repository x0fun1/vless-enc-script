// Wire behavior follows Xray-core v26.11.9, proxy/vless/encryption/server.go.
// SPDX-License-Identifier: MPL-2.0
use crate::{
    config::{Appearance, DEFAULT_RESUMES, EncryptionConfig, Limits},
    crypto::{Aead, Algorithm, HeaderMask, header_mask, mask_from_key},
    expiring::ExpiringCache,
    record::{Reader, Writer, write_flushed},
};
use anyhow::{Context, Result, ensure};
use ctr::cipher::StreamCipher;
use ml_kem::{
    MlKem768,
    kem::{Decapsulate, Encapsulate, KeyExport, KeyInit, TryKeyInit},
};
use rand::{RngCore, rngs::OsRng};
use std::{
    collections::HashSet,
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type KemSecret = ml_kem::DecapsulationKey<MlKem768>;
type KemPublic = ml_kem::EncapsulationKey<MlKem768>;
const AUTH_CIPHERTEXT_BYTES: usize = 1088;
// Upper bound even if a future allocator leaves more spare slots.
const BURST_CEILING: usize = 1792;

#[derive(Debug)]
pub struct RetryRequired;
impl fmt::Display for RetryRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("client must retry without the cached 0-RTT session")
    }
}
impl std::error::Error for RetryRequired {}

pub fn is_retry_required(error: &anyhow::Error) -> bool {
    error.is::<RetryRequired>()
}

fn resume_requires_new_handshake(error: &anyhow::Error) -> bool {
    matches!(
        error.to_string().as_str(),
        "expired or unknown session ticket"
            | "expired session ticket"
            | "session replay cache limit reached; renegotiation needed"
    )
}

struct AuthKey {
    secret: Box<KemSecret>,
    public_mask_key: [u8; 32],
    hash: blake3::Hash,
}

struct Session {
    pfs: Zeroizing<[u8; 64]>,
    seen: HashSet<[u8; 32]>,
}

pub struct Server {
    keys: Vec<AuthKey>,
    relays_length: usize,
    appearance: Appearance,
    advertised_lifetime: u16,
    resume_budget: usize,
    allow_burst: bool,
    sessions: Mutex<ExpiringCache<[u8; 16], Session>>,
}

impl Server {
    pub fn new(config: EncryptionConfig, limits: Limits) -> Result<Self> {
        ensure!(
            (1..=8).contains(&config.keys.len()),
            "one to eight ML-KEM authentication keys are required"
        );
        let mut keys = Vec::new();
        for bytes in &config.keys {
            let secret = KemSecret::new_from_slice(bytes).context("ML-KEM seed")?;
            let public = secret.encapsulation_key().to_bytes();
            keys.push(AuthKey {
                secret: Box::new(secret),
                hash: blake3::hash(&public),
                public_mask_key: blake3::derive_key("VLESS", &public),
            });
        }
        let relays_length = keys.len() * (AUTH_CIPHERTEXT_BYTES + 32) - 32;
        // Plan for eight new requests/s per ticket, not a connection rate
        // limit. A client cannot renew in a resumed handshake. Give it time
        // to rotate before the replay set fills, plus up to 2s in transit.
        let by_budget = (limits.max_resumes_per_session / 8).max(1) as u16;
        let transit = (config.lifetime / 2).min(2);
        let advertised_lifetime = (config.lifetime - transit).min(by_budget);
        let sessions = ExpiringCache::new(
            limits.max_sessions,
            Duration::from_secs((advertised_lifetime + transit).into()),
        );
        Ok(Self {
            keys,
            relays_length,
            appearance: config.appearance,
            advertised_lifetime,
            resume_budget: limits.max_resumes_per_session,
            allow_burst: limits.max_resumes_per_session == DEFAULT_RESUMES
                && !limits.strict_resume_limit,
            sessions: Mutex::new(sessions),
        })
    }

    pub fn prune(&self) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prune(Instant::now());
    }

    fn ticket(&self, pfs: Zeroizing<[u8; 64]>) -> [u8; 16] {
        let mut ticket = [0; 16];
        OsRng.fill_bytes(&mut ticket);
        // Do not evict live tickets to make room: that interrupts a valid 0-RTT
        // client. Advertise 1-RTT when the bounded cache cannot accept a ticket.
        ticket[..2].copy_from_slice(&self.advertised_lifetime.to_be_bytes());
        if self.advertised_lifetime == 0 {
            return ticket;
        }
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if !sessions.insert(
            ticket,
            Session {
                pfs,
                seen: HashSet::new(),
            },
            Instant::now(),
        ) {
            ticket[..2].fill(0);
        }
        ticket
    }

    fn resume(&self, ticket: [u8; 16], nfs: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let s = sessions
            .get_mut(&ticket, Instant::now())
            .context("expired or unknown session ticket")?;
        // A resumed handshake cannot deliver a new ticket. Bridge short
        // bursts with already allocated slots, never evict a live replay
        // record or extend the expiry, and keep custom limits strict.
        let used = s.seen.len();
        ensure!(
            used < self.resume_budget
                || (self.allow_burst && used < BURST_CEILING && used < s.seen.capacity()),
            "session replay cache limit reached; renegotiation needed"
        );
        ensure!(s.seen.insert(*nfs), "session replay detected");
        let mut united = Zeroizing::new(Vec::with_capacity(96));
        united.extend_from_slice(&s.pfs[..]);
        united.extend_from_slice(nfs);
        Ok(united)
    }

    pub async fn handshake<S, R, W>(
        &self,
        mut socket: S,
        split: impl FnOnce(S) -> (R, W),
    ) -> Result<(Reader, Writer, bool)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        // The relay and encrypted length are both fixed for this node.
        let mut hello = vec![0; 16 + self.relays_length + 18];
        socket
            .read_exact(&mut hello)
            .await
            .context("read authentication relay")?;
        let iv: [u8; 16] = hello[..16].try_into()?;
        let (relays, encrypted_length) = hello[16..].split_at_mut(self.relays_length);
        let mut offset = 0;
        let mut previous: Option<HeaderMask> = None;
        let mut nfs = Zeroizing::new([0; 32]);
        for (j, key) in self.keys.iter().enumerate() {
            if let Some(mask) = &mut previous {
                mask.apply_keystream(&mut relays[offset..offset + 32]);
            }
            if self.appearance != Appearance::Native {
                mask_from_key(&key.public_mask_key, &iv)
                    .apply_keystream(&mut relays[offset..offset + AUTH_CIPHERTEXT_BYTES]);
            }
            let shared = Zeroizing::new(
                key.secret
                    .decapsulate_slice(&relays[offset..offset + AUTH_CIPHERTEXT_BYTES])?,
            );
            nfs.copy_from_slice(&shared);
            offset += AUTH_CIPHERTEXT_BYTES;
            if j + 1 < self.keys.len() {
                let mut mask = header_mask(&nfs[..], &iv);
                mask.apply_keystream(&mut relays[offset..offset + 32]);
                ensure!(
                    relays[offset..offset + 32] == self.keys[j + 1].hash.as_bytes()[..],
                    "authentication relay mismatch"
                );
                offset += 32;
                previous = Some(mask);
            }
        }

        let mut nfs_aead = Aead::new(&iv, &nfs[..], Algorithm::Aes);
        let mut length_bytes: [u8; 18] = encrypted_length[..].try_into()?;
        if nfs_aead.open(&mut length_bytes, &[], None).is_err() {
            nfs_aead = Aead::new(&iv, &nfs[..], Algorithm::ChaCha);
            length_bytes.copy_from_slice(encrypted_length);
            nfs_aead
                .open(&mut length_bytes, &[], None)
                .context("authentication key/cipher mismatch")?;
        }
        let length = u16::from_be_bytes(length_bytes[..2].try_into()?) as usize;
        let algorithm = nfs_aead.algorithm;
        let finish = |socket, united: Zeroizing<Vec<u8>>, up, down, down_iv: &[u8; 16], resumed| {
            let masked = self.appearance == Appearance::Random;
            let up_mask = masked.then(|| header_mask(&united, &iv));
            let down_mask = masked.then(|| header_mask(&united, down_iv));
            let united = Arc::new(united);
            let (read, write) = split(socket);
            Ok((
                Reader::new(read, up, up_mask, united.clone()),
                Writer::new(write, down, down_mask, united),
                resumed,
            ))
        };
        if length == 32 {
            ensure!(self.advertised_lifetime != 0, "0-RTT disabled");
            let mut encrypted_ticket = [0; 32];
            socket.read_exact(&mut encrypted_ticket).await?;
            let ticket_context = encrypted_ticket;
            let len = nfs_aead.open(&mut encrypted_ticket, &[], None)?;
            let united = match self.resume(encrypted_ticket[..len].try_into()?, &nfs) {
                Ok(key) => key,
                Err(e) => {
                    // A deliberately invalid record header causes official clients
                    // to invalidate their cached ticket and perform a fresh handshake.
                    write_flushed(&mut socket, &[0; 32]).await?;
                    if resume_requires_new_handshake(&e) {
                        return Err(e.context(RetryRequired));
                    }
                    return Err(e);
                }
            };
            let mut server_random = [0; 16];
            OsRng.fill_bytes(&mut server_random);
            write_flushed(&mut socket, &server_random).await?;
            let up = Aead::new(&ticket_context, &united, algorithm);
            let down = Aead::new(&server_random, &united, algorithm);
            return finish(socket, united, up, down, &server_random, true);
        }

        ensure!(length >= 1232, "hybrid public key exchange too short");
        let mut peer_pfs = hello;
        peer_pfs.resize(length, 0);
        socket.read_exact(&mut peer_pfs).await?;
        nfs_aead.open(&mut peer_pfs, &[], None)?;
        let kem = KemPublic::new_from_slice(&peer_pfs[..1184])
            .context("invalid ML-KEM encapsulation key")?;
        let (ciphertext, mlkem_shared) = kem.encapsulate();
        let mlkem_shared = Zeroizing::new(mlkem_shared);
        let peer: [u8; 32] = peer_pfs[1184..1216].try_into()?;
        ensure!(peer[31] <= 127, "noncanonical X25519 ephemeral key");
        let ephemeral = StaticSecret::random_from_rng(OsRng);
        let shared = ephemeral.diffie_hellman(&PublicKey::from(peer));
        ensure!(shared.was_contributory(), "invalid X25519 ephemeral key");
        let mut pfs = Zeroizing::new([0; 64]);
        pfs[..32].copy_from_slice(&mlkem_shared);
        pfs[32..].copy_from_slice(shared.as_bytes());
        let mut server_hello = Vec::with_capacity(1088 + 32 + 16 + 32 + 18 + 17);
        server_hello.extend_from_slice(&ciphertext);
        server_hello.extend_from_slice(PublicKey::from(&ephemeral).as_bytes());
        let mut united = Zeroizing::new(Vec::with_capacity(96));
        united.extend_from_slice(&pfs[..]);
        united.extend_from_slice(&nfs[..]);
        let up = Aead::new(&peer_pfs[..1216], &united, algorithm);
        let mut down = Aead::new(&server_hello, &united, algorithm);
        let ticket = self.ticket(pfs);
        nfs_aead.seal(&mut server_hello, 0, &[], Some([255; 12]))?;
        // Minimum valid encrypted padding = 18-byte length plus a tagged byte.
        let mut pad = [0];
        OsRng.fill_bytes(&mut pad);
        for field in [ticket.as_slice(), &17u16.to_be_bytes(), &pad] {
            let offset = server_hello.len();
            server_hello.extend_from_slice(field);
            down.seal(&mut server_hello, offset, &[], None)?;
        }
        write_flushed(&mut socket, &server_hello).await?;
        let mut client_pad_len = [0; 18];
        socket.read_exact(&mut client_pad_len).await?;
        nfs_aead.open(&mut client_pad_len, &[], None)?;
        let client_pad_len = u16::from_be_bytes(client_pad_len[..2].try_into()?) as usize;
        ensure!(client_pad_len >= 16, "invalid client padding length");
        let mut client_pad = peer_pfs;
        client_pad.resize(client_pad_len, 0);
        socket.read_exact(&mut client_pad).await?;
        nfs_aead.open(&mut client_pad, &[], None)?;
        finish(socket, united, up, down, &ticket, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn resumed_nfs_is_accepted_exactly_once_within_budget(
            budget in 1usize..17, values in prop::collection::vec(0u8..24, 0..100)
        ) {
            let server = configured_instance(1, 600, budget);
            let ticket = server.ticket(Zeroizing::new([41; 64]));
            let mut seen = HashSet::new();
            for value in values {
                let expected = seen.len() < budget && !seen.contains(&value);
                prop_assert_eq!(server.resume(ticket, &[value; 32]).is_ok(), expected);
                if expected {
                    seen.insert(value);
                }
            }
        }

        #[test]
        fn ticket_pressure_preserves_every_live_session(capacity in 0usize..17, requests in 0usize..64) {
            let server = instance(capacity);
            let mut accepted = Vec::new();
            for _ in 0..requests {
                let ticket = server.ticket(Zeroizing::new([41; 64]));
                if accepted.len() < capacity {
                    prop_assert_eq!(u16::from_be_bytes(ticket[..2].try_into().unwrap()), 128);
                    accepted.push(ticket);
                } else {
                    prop_assert_eq!(&ticket[..2], &[0, 0]);
                }
            }
            for ticket in accepted {
                prop_assert!(server.resume(ticket, &[43; 32]).is_ok());
            }
            prop_assert_eq!(
                server.sessions.lock().unwrap().len(),
                capacity.min(requests)
            );
        }
    }

    #[test]
    fn ticket_lifetime_reserves_transit_time_and_preserves_short_settings() {
        for (lifetime, budget, expected) in [
            (0, 1024, 0),
            (1, 1024, 1),
            (2, 1024, 1),
            (3, 1024, 2),
            (10, 1024, 8),
            (600, 1024, 128),
            (600, 1, 1),
            (65535, 4096, 512),
        ] {
            let server = configured_instance(1, lifetime, budget);
            let ticket = server.ticket(Zeroizing::new([41; 64]));
            assert_eq!(
                u16::from_be_bytes(ticket[..2].try_into().unwrap()),
                expected
            );
            assert_eq!(server.resume(ticket, &[43; 32]).is_ok(), lifetime != 0);
        }
    }
    #[test]
    fn default_ticket_uses_spare_capacity_without_growing_or_forgetting_replays() {
        let server = instance(1);
        let ticket = server.ticket(Zeroizing::new([41; 64]));
        let nonce = |i: u32| {
            let mut nfs = [0; 32];
            nfs[..4].copy_from_slice(&i.to_be_bytes());
            nfs
        };
        let capacity = || {
            server
                .sessions
                .lock()
                .unwrap()
                .get_mut(&ticket, Instant::now())
                .unwrap()
                .seen
                .capacity()
        };
        for i in 1..=1024 {
            server.resume(ticket, &nonce(i)).unwrap();
        }
        let before = capacity();
        server.resume(ticket, &nonce(1025)).unwrap();
        assert!(server.resume(ticket, &nonce(1)).is_err());
        assert!(server.resume(ticket, &nonce(1025)).is_err());
        for i in 1026..=BURST_CEILING as u32 {
            server.resume(ticket, &nonce(i)).unwrap();
        }
        assert_eq!(capacity(), before);
        let error = server
            .resume(ticket, &nonce(BURST_CEILING as u32 + 1))
            .unwrap_err();
        assert!(resume_requires_new_handshake(&error));
        assert_eq!(capacity(), before);
    }

    #[test]
    fn strict_limit_keeps_the_original_cutoff_even_with_free_slots() {
        let limits: Limits =
            serde_json::from_str(r#"{"max_resumes_per_session":1024,"strict_resume_limit":true}"#)
                .unwrap();
        let server = Server::new(
            EncryptionConfig {
                appearance: Appearance::Native,
                lifetime: 600,
                keys: vec![Zeroizing::new(vec![42; 64])],
            },
            limits,
        )
        .unwrap();
        let ticket = server.ticket(Zeroizing::new([41; 64]));
        for i in 0..DEFAULT_RESUMES {
            let mut nfs = [0; 32];
            nfs[..4].copy_from_slice(&(i as u32).to_be_bytes());
            server.resume(ticket, &nfs).unwrap();
        }
        let error = server.resume(ticket, &[255; 32]).unwrap_err();
        assert!(resume_requires_new_handshake(&error));
    }

    #[test]
    fn concurrent_resume_of_one_nfs_has_one_winner() {
        let server = Arc::new(instance(1));
        let ticket = server.ticket(Zeroizing::new([41; 64]));
        let barrier = Arc::new(std::sync::Barrier::new(16));
        let tasks: Vec<_> = (0..16)
            .map(|_| {
                let server = server.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    server.resume(ticket, &[43; 32]).is_ok()
                })
            })
            .collect();
        assert_eq!(
            tasks
                .into_iter()
                .map(|task| task.join().unwrap())
                .filter(|accepted| *accepted)
                .count(),
            1
        );
    }
    fn instance(max_sessions: usize) -> Server {
        configured_instance(max_sessions, 600, 1024)
    }
    fn configured_instance(
        max_sessions: usize,
        lifetime: u16,
        max_resumes_per_session: usize,
    ) -> Server {
        let config = EncryptionConfig {
            appearance: Appearance::Native,
            lifetime,
            keys: vec![Zeroizing::new(vec![42; 64])],
        };
        let limits = Limits {
            max_sessions,
            max_resumes_per_session,
            ..Limits::default()
        };
        Server::new(config, limits).unwrap()
    }
    #[test]
    fn replay_of_resumed_authentication_is_rejected() {
        let server = instance(2);
        let ticket = server.ticket(Zeroizing::new([41; 64]));
        assert!(server.resume(ticket, &[43; 32]).is_ok());
        assert!(server.resume(ticket, &[43; 32]).is_err());
        assert!(server.resume(ticket, &[44; 32]).is_ok());
    }
    #[test]
    fn retry_marker_survives_handshake_contexts() {
        let marked = anyhow::anyhow!("unknown ticket")
            .context(RetryRequired)
            .context("encryption handshake")
            .context("handshake timeout");
        assert!(is_retry_required(&marked));
        assert!(!is_retry_required(&anyhow::anyhow!("ordinary error")));
    }
    #[test]
    fn only_expected_session_expiry_requests_a_clean_retry() {
        assert!(resume_requires_new_handshake(&anyhow::anyhow!(
            "expired or unknown session ticket"
        )));
        assert!(resume_requires_new_handshake(&anyhow::anyhow!(
            "expired session ticket"
        )));
        assert!(resume_requires_new_handshake(&anyhow::anyhow!(
            "session replay cache limit reached; renegotiation needed"
        )));
        assert!(!resume_requires_new_handshake(&anyhow::anyhow!(
            "session replay detected"
        )));
    }

    #[test]
    fn full_cache_preserves_live_sessions_and_advertises_one_rtt() {
        let server = instance(1);
        let first = server.ticket(Zeroizing::new([41; 64]));
        let second = server.ticket(Zeroizing::new([42; 64]));
        assert_eq!(&second[..2], &[0, 0]);
        assert!(server.resume(first, &[43; 32]).is_ok());
        assert_eq!(server.sessions.lock().unwrap().len(), 1);
    }
    #[test]
    fn expired_sessions_are_rejected_and_pruned() {
        let server = instance(1);
        *server.sessions.lock().unwrap() = ExpiringCache::new(1, Duration::from_millis(1));
        let ticket = server.ticket(Zeroizing::new([41; 64]));
        server
            .sessions
            .lock()
            .unwrap()
            .prune(Instant::now() + Duration::from_secs(1));
        assert!(server.resume(ticket, &[43; 32]).is_err());
        server.prune();
        assert_eq!(server.sessions.lock().unwrap().len(), 0);
    }
}
