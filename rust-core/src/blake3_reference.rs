//! Adapted from the BLAKE3 reference implementation for one-shot binary KDF contexts.
//! Section 5.1 of https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
//! describes the original. Material hashing uses the optimized blake3 crate.

const OUT_LEN: usize = 32;
const BLOCK_LEN: usize = 64;
const CHUNK_LEN: usize = 1024;

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const PARENT: u32 = 1 << 2;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

// The mixing function, G, which mixes either a column or a diagonal.
fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    // Mix the columns.
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    // Mix the diagonals.
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut permuted = [0; 16];
    for i in 0..16 {
        permuted[i] = m[MSG_PERMUTATION[i]];
    }
    *m = permuted;
}

fn compress(
    chaining_value: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 8] {
    let counter_low = counter as u32;
    let counter_high = (counter >> 32) as u32;
    #[rustfmt::skip]
    let mut state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        IV[0],             IV[1],             IV[2],             IV[3],
        counter_low,       counter_high,      block_len,         flags,
    ];
    let mut block = *block_words;

    round(&mut state, &block);
    for _ in 1..7 {
        permute(&mut block);
        round(&mut state, &block);
    }
    // Only the first eight output words are used for a 32-byte context key.
    core::array::from_fn(|i| state[i] ^ state[i + 8])
}

fn block_words(bytes: &[u8; BLOCK_LEN]) -> [u32; 16] {
    let (words, _) = bytes.as_chunks::<4>();
    core::array::from_fn(|i| u32::from_le_bytes(words[i]))
}

// All callers already have the full context. The left subtree contains the
// largest power-of-two number of chunks strictly smaller than the total.
// Even the maximum wire context (16,645 bytes) needs only five splits.
fn subtree(mut input: &[u8], counter: u64, root: u32) -> [u32; 8] {
    if input.len() > CHUNK_LEN {
        let mid = input.len().next_power_of_two() / 2;
        let (left, right) = input.split_at(mid);
        let mut parent = [0; 16];
        parent[..8].copy_from_slice(&subtree(left, counter, 0));
        parent[8..].copy_from_slice(&subtree(right, counter + (mid / CHUNK_LEN) as u64, 0));
        return compress(
            &IV,
            &parent,
            0,
            BLOCK_LEN as u32,
            DERIVE_KEY_CONTEXT | PARENT | root,
        );
    }

    let mut cv = IV;
    let mut flags = DERIVE_KEY_CONTEXT | CHUNK_START;
    // Leave the last block (including an empty or full one) for CHUNK_END.
    while input.len() > BLOCK_LEN {
        let (block, rest) = input.split_first_chunk::<BLOCK_LEN>().unwrap();
        cv = compress(&cv, &block_words(block), counter, BLOCK_LEN as u32, flags);
        input = rest;
        flags = DERIVE_KEY_CONTEXT;
    }
    let mut last = [0; BLOCK_LEN];
    last[..input.len()].copy_from_slice(input);
    compress(
        &cv,
        &block_words(&last),
        counter,
        input.len() as u32,
        flags | CHUNK_END | root,
    )
}

pub fn context_key(context: &[u8]) -> [u8; OUT_LEN] {
    let words = subtree(context, 0, ROOT);
    let mut hash = [0; OUT_LEN];
    for (word, bytes) in words.iter().zip(hash.as_chunks_mut::<4>().0) {
        *bytes = word.to_le_bytes();
    }
    hash
}
