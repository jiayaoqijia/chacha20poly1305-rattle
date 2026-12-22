// Copyright 2026 The chacha20poly1305-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// What the ciphers do for one line of the test file. tests/oracle compiles this file too, against the Rust crate, so
// both programs make the same calls through the functions of their module `api`.

use crate::api::*;
use crate::bytes::{Digest, Random, bytes};

fn key_of(random: &mut Random) -> [u8; 32] {
    let mut key = [0u8; 32];
    for i in 0..32 {
        key[i] = random.next() as u8;
    }
    key
}

fn nonce_of(random: &mut Random) -> [u8; 24] {
    let mut nonce = [0u8; 24];
    for i in 0..24 {
        nonce[i] = random.next() as u8;
    }
    nonce
}

fn put(digest: &mut Digest, opened: Option<Vec<u8>>) {
    match opened {
        Some(text) => {
            digest.number(1);
            digest.bytes(&text);
        }
        None => digest.number(0),
    }
}

// One line for one cipher. `kind` is `v` for the methods that return a vector, `p` for those that change a vector in
// place, and `d` for those with a separate tag. Each also opens altered messages, which have to be refused.
macro_rules! run {
    ($seal:ident, $open:ident, $seal_in:ident, $open_in:ident, $seal_d:ident, $open_d:ident,
     $key:expr, $nonce:expr, $kind:expr, $pattern:expr, $seed:expr, $len:expr, $alen:expr) => {{
        let key: [u8; 32] = $key;
        let nonce: [u8; 24] = $nonce;
        let mut random = Random { state: $seed ^ 0x3141592653589793 };
        let msg = bytes($pattern, $seed, $len);
        let aad = bytes(3, $seed ^ 0x2718281828459045, $alen);
        let mut other_aad = aad.clone();
        other_aad.push(random.next() as u8);
        let mut digest = Digest::new();
        if $kind == b'v' {
            let sealed = match $seal(&key, &nonce, &msg, &aad) {
                Some(sealed) => sealed,
                None => Vec::new(),
            };
            digest.number(sealed.len() as u64);
            digest.bytes(&sealed);
            put(&mut digest, $open(&key, &nonce, &sealed, &aad));
            // One bit changed, anywhere in the text or the tag
            let mut changed = sealed.clone();
            let at = (random.next() % changed.len() as u64) as usize;
            changed[at] ^= 1 << (random.next() % 8);
            put(&mut digest, $open(&key, &nonce, &changed, &aad));
            // Cut short, also shorter than a tag
            let cut = (random.next() % changed.len() as u64) as usize;
            let mut short = Vec::new();
            short.extend_from_slice(&sealed[..cut]);
            put(&mut digest, $open(&key, &nonce, &short, &aad));
            // Other additional data, another nonce, another key
            put(&mut digest, $open(&key, &nonce, &sealed, &other_aad));
            let mut other_nonce = nonce;
            other_nonce[(random.next() % 12) as usize] ^= 1;
            put(&mut digest, $open(&key, &other_nonce, &sealed, &aad));
            let mut other_key = key;
            other_key[(random.next() % 32) as usize] ^= 128;
            put(&mut digest, $open(&other_key, &nonce, &sealed, &aad));
        } else if $kind == b'p' {
            let mut buffer = msg.clone();
            digest.number($seal_in(&key, &nonce, &aad, &mut buffer) as u64);
            digest.bytes(&buffer);
            let mut changed = buffer.clone();
            let at = (random.next() % changed.len() as u64) as usize;
            changed[at] ^= 1 << (random.next() % 8);
            let before = changed.clone();
            digest.number($open_in(&key, &nonce, &aad, &mut changed) as u64);
            digest.number((changed == before) as u64);
            let mut short = Vec::new();
            short.extend_from_slice(&buffer[..(random.next() % 16) as usize]);
            digest.number($open_in(&key, &nonce, &aad, &mut short) as u64);
            digest.number(short.len() as u64);
            digest.number($open_in(&key, &nonce, &aad, &mut buffer) as u64);
            digest.bytes(&buffer);
        } else {
            let mut buffer = msg.clone();
            let tag = match $seal_d(&key, &nonce, &aad, &mut buffer) {
                Some(tag) => tag,
                None => [0u8; 16],
            };
            digest.bytes(&buffer);
            digest.bytes(&tag);
            let mut wrong = tag;
            wrong[(random.next() % 16) as usize] ^= 1 << (random.next() % 8);
            let before = buffer.clone();
            digest.number($open_d(&key, &nonce, &aad, &mut buffer, &wrong) as u64);
            digest.number((buffer == before) as u64);
            if buffer.len() > 0 {
                let mut changed = buffer.clone();
                let at = (random.next() % changed.len() as u64) as usize;
                changed[at] ^= 1 << (random.next() % 8);
                digest.number($open_d(&key, &nonce, &aad, &mut changed, &tag) as u64);
            }
            digest.number($open_d(&key, &nonce, &aad, &mut buffer, &tag) as u64);
            digest.bytes(&buffer);
        }
        digest.finish()
    }};
}

/// Two numbers: ChaCha20Poly1305, which takes the first 12 bytes of the nonce, and XChaCha20Poly1305.
pub fn digests(kind: u8, key_seed: u64, pattern: u64, seed: u64, len: usize, alen: usize) -> [u64; 2] {
    let mut random = Random { state: key_seed };
    let key = key_of(&mut random);
    let nonce = nonce_of(&mut random);
    [
        run!(c_seal, c_open, c_seal_in, c_open_in, c_seal_d, c_open_d, key, nonce, kind, pattern, seed, len, alen),
        run!(x_seal, x_open, x_seal_in, x_open_in, x_seal_d, x_open_d, key, nonce, kind, pattern, seed, len, alen),
    ]
}
