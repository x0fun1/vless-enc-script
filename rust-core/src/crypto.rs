use anyhow::{Result, bail};
use blake3::hazmat::HasherExt;
use ctr::cipher::{KeyIvInit, StreamCipher};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use zeroize::{Zeroize, Zeroizing};

// Only random appearance carries a CTR key schedule in each direction.
pub type HeaderMask = Box<ctr::Ctr128BE<aes_gcm::aes::Aes256>>;

// Xray uses arbitrary binary BLAKE3 contexts, which the upstream Rust public
// API cannot accept as &str. The reference implementation hashes that context
// with DERIVE_KEY_CONTEXT; the optimized crate handles DERIVE_KEY_MATERIAL.
pub fn derive_key(context: &[u8], material: &[u8]) -> Zeroizing<[u8; 32]> {
    let context_key = Zeroizing::new(crate::blake3_reference::context_key(context));
    let mut hasher = blake3::Hasher::new_from_context_key(&context_key);
    hasher.update(material);
    let output = Zeroizing::new(*hasher.finalize().as_bytes());
    hasher.zeroize();
    output
}

pub fn header_mask(key: &[u8], iv: &[u8; 16]) -> HeaderMask {
    let k = Zeroizing::new(blake3::derive_key("VLESS", key));
    mask_from_key(&k, iv)
}

pub fn mask_from_key(key: &[u8; 32], iv: &[u8; 16]) -> HeaderMask {
    Box::new(ctr::Ctr128BE::new(key.into(), iv.into()))
}

#[derive(Clone, Copy, Debug)]
pub enum Algorithm {
    Aes,
    ChaCha,
}

pub struct Aead {
    cipher: Box<LessSafeKey>,
    pub nonce: [u8; 12],
    pub algorithm: Algorithm,
}

impl Aead {
    pub fn new(context: &[u8], material: &[u8], algorithm: Algorithm) -> Self {
        let key = derive_key(context, material);
        let suite = match algorithm {
            Algorithm::Aes => &aead::AES_256_GCM,
            Algorithm::ChaCha => &aead::CHACHA20_POLY1305,
        };
        let key = UnboundKey::new(suite, &key[..]).expect("32-byte AEAD key");
        Self {
            cipher: Box::new(LessSafeKey::new(key)),
            nonce: [0; 12],
            algorithm,
        }
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        for b in self.nonce.iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
        self.nonce
    }

    // The wire protocol counts from one, with an explicit nonce for the
    // server's key exchange. Record callers rekey immediately after wrap.
    fn nonce(&mut self, explicit: Option<[u8; 12]>) -> Nonce {
        Nonce::assume_unique_for_key(explicit.unwrap_or_else(|| self.next_nonce()))
    }

    pub fn seal(
        &mut self,
        data: &mut Vec<u8>,
        start: usize,
        aad: &[u8],
        explicit: Option<[u8; 12]>,
    ) -> Result<()> {
        let nonce = self.nonce(explicit);
        let tag = self
            .cipher
            .seal_in_place_separate_tag(nonce, Aad::from(aad), &mut data[start..])
            .map_err(|_| anyhow::anyhow!("AEAD encryption failed"))?;
        data.extend_from_slice(tag.as_ref());
        Ok(())
    }

    pub fn open(
        &mut self,
        data: &mut [u8],
        aad: &[u8],
        explicit: Option<[u8; 12]>,
    ) -> Result<usize> {
        let nonce = self.nonce(explicit);
        if let Ok(plain) = self.cipher.open_in_place(nonce, Aad::from(aad), data) {
            Ok(plain.len())
        } else {
            data.zeroize();
            bail!("AEAD authentication failed");
        }
    }
}

pub fn mask_header(mask: &mut Option<HeaderMask>, header: &mut [u8; 5]) {
    if let Some(mask) = mask {
        mask.apply_keystream(header);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn kdf_matches_upstream_for_generated_unicode_contexts(
            context in prop::collection::vec(any::<char>(), 0..2048),
            material in prop::collection::vec(any::<u8>(), 0..4096),
        ) {
            let context: String = context.into_iter().collect();
            prop_assert_eq!(
                *derive_key(context.as_bytes(), &material),
                blake3::derive_key(&context, &material)
            );
        }

        #[test]
        fn nonce_is_big_endian_increment_modulo_96_bits(nonce in any::<[u8; 12]>()) {
            let mut cipher = Aead::new(b"nonce property", &[42; 96], Algorithm::Aes);
            cipher.nonce = nonce;
            let mut integer = [0; 16];
            integer[4..].copy_from_slice(&nonce);
            let expected = (u128::from_be_bytes(integer) + 1) & ((1u128 << 96) - 1);
            prop_assert_eq!(&cipher.next_nonce()[..], &expected.to_be_bytes()[4..]);
        }

        #[test]
        fn aead_authenticates_all_payload_and_aad_bytes(
            payload in prop::collection::vec(any::<u8>(), 0..4096),
            aad in prop::collection::vec(any::<u8>(), 0..128),
            nonce in any::<[u8; 12]>(), key in any::<[u8; 32]>(),
            chacha in any::<bool>(), position in any::<usize>(),
        ) {
            let algorithm = if chacha {
                Algorithm::ChaCha
            } else {
                Algorithm::Aes
            };
            let mut encrypted = payload.clone();
            Aead::new(b"AEAD property", &key, algorithm)
                .seal(&mut encrypted, 0, &aad, Some(nonce))
                .unwrap();
            // Compare ciphertext and tag to the 0.3.10 provider, including
            // nonempty AAD and arbitrary explicit nonces.
            let derived = derive_key(b"AEAD property", &key);
            let mut reference = payload.clone();
            if chacha {
                chacha20poly1305::ChaCha20Poly1305::new((&*derived).into())
                    .encrypt_in_place((&nonce).into(), &aad, &mut reference).unwrap();
            } else {
                aes_gcm::Aes256Gcm::new((&*derived).into())
                    .encrypt_in_place((&nonce).into(), &aad, &mut reference).unwrap();
            }
            prop_assert_eq!(&encrypted, &reference);
            let mut valid = encrypted.clone();
            let len = Aead::new(b"AEAD property", &key, algorithm)
                .open(&mut valid, &aad, Some(nonce))
                .unwrap();
            prop_assert_eq!(&valid[..len], &payload);
            let mut changed_aad = aad.clone();
            if changed_aad.is_empty() {
                changed_aad.push(0);
            } else {
                let index = position % changed_aad.len();
                changed_aad[index] ^= 1;
            }
            let mut wrong_aad = encrypted.clone();
            prop_assert!(
                Aead::new(b"AEAD property", &key, algorithm)
                    .open(&mut wrong_aad, &changed_aad, Some(nonce))
                    .is_err()
            );
            prop_assert!(wrong_aad.iter().all(|byte| *byte == 0));
            let index = position % encrypted.len();
            encrypted[index] ^= 1;
            prop_assert!(
                Aead::new(b"AEAD property", &key, algorithm)
                    .open(&mut encrypted, &aad, Some(nonce))
                    .is_err()
            );
            prop_assert!(encrypted.iter().all(|byte| *byte == 0));
        }

        #[test]
        fn header_mask_is_independent_of_write_partition(
            key in any::<[u8; 32]>(), iv in any::<[u8; 16]>(),
            data in prop::collection::vec(any::<u8>(), 0..8192), chunk in 1usize..257,
        ) {
            let mut whole = data.clone();
            let mut split = data.clone();
            header_mask(&key, &iv).apply_keystream(&mut whole);
            let mut mask = header_mask(&key, &iv);
            for bytes in split.chunks_mut(chunk) {
                mask.apply_keystream(bytes);
            }
            prop_assert_eq!(&split, &whole);
            header_mask(&key, &iv).apply_keystream(&mut split);
            prop_assert_eq!(split, data);
        }
    }

    #[test]
    fn binary_context_kdf_preserves_pre_optimization_vectors() {
        // Generated with the complete BLAKE3 reference KDF at 9895ed9.
        // Include non-UTF8 bytes and both sides of block/chunk/tree boundaries.
        for (length, expected) in [
            (
                0,
                "cfe68c20d2dc7fbcaa721e16e6012a9069ac57393d9e940be84bd298dc9924f4",
            ),
            (
                1,
                "ef31471bbbd4d916dc20b87405cf9fd2c791cfa8896064613d3693a8eaee011f",
            ),
            (
                63,
                "e5164ce0876a658663f357462508185c4a9605e253d1075be093b8eff4fd231d",
            ),
            (
                64,
                "42b07c219229d32ab1c046aea19fc9f2d7a034261e0aad036dacaffc79719937",
            ),
            (
                65,
                "97f39ad8405df2f4dd114b54879695299538cffee79e57b87f0634cf6bcdd749",
            ),
            (
                1023,
                "a75d8b1d4d25f38ad0f7a115f5a35c1d678d11731974706107575826420e58aa",
            ),
            (
                1024,
                "441fe543fd13a740fc462e97fcd7a45282934d7f3b41b78f51882908424ccc7b",
            ),
            (
                1025,
                "3a98cd969762583b829356f77a6546abed308e8580444bcdfde1b26535dbb68c",
            ),
            (
                1216,
                "a40e9284c34f68f8be544c2e4d87a7471cf193a7ec1b6662a78b4fe6c67d8262",
            ),
            (
                2048,
                "cd234d2bef7d7afa2ec5fb07358a12e62c8a32e1be0fdf0b9e80559e5bda7b02",
            ),
            (
                2049,
                "981370765faad75fba48b459e521df657842b185c3d97c24f174e44ccf0d547e",
            ),
            (
                16384,
                "4d445bd4fc052056483b186b86802dd11a4e922baaad0a8167a99500d64583d6",
            ),
            (
                16645,
                "6508aac19ea5ad3e68efb96a339c5b24900c898bd60ba96b5cb88c4e8ce96192",
            ),
            (
                65536,
                "cc01c4949e213f62ca764be5f4fa85cd40898538e4d8c0d591c6b1e36258f09a",
            ),
        ] {
            let context: Vec<u8> = (0..length).map(|i| (i * 131 + 255) as u8).collect();
            let material: Vec<u8> = (0..96).map(|i| (i * 17) as u8).collect();
            let actual = derive_key(&context, &material)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            assert_eq!(actual, expected, "context length {length}");
        }
    }
}
