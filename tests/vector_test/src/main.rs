// Copyright 2026 The chacha20poly1305-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Runs the ciphers as the file named on the command line says, which tests/oracle wrote. Its first lines say how to
// read it.

mod bytes;
mod cases;

/// What `cases.rs` uses, over the proved library.
mod api {
    use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

    fn short(nonce: &[u8; 24]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n.copy_from_slice(&nonce[..12]);
        n
    }

    pub fn c_seal(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(key);
        let sealed = if aad.len() == 0 {
            cipher.encrypt(&short(nonce), msg)
        } else {
            cipher.encrypt_payload(&short(nonce), msg, aad)
        };
        match sealed {
            Ok(sealed) => Some(sealed),
            Err(_) => None,
        }
    }

    pub fn c_open(key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new(key);
        let opened = if aad.len() == 0 {
            cipher.decrypt(&short(nonce), sealed)
        } else {
            cipher.decrypt_payload(&short(nonce), sealed, aad)
        };
        match opened {
            Ok(text) => Some(text),
            Err(_) => None,
        }
    }

    pub fn c_seal_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
        ChaCha20Poly1305::new(key).encrypt_in_place(&short(nonce), aad, buffer).is_ok()
    }

    pub fn c_open_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
        ChaCha20Poly1305::new(key).decrypt_in_place(&short(nonce), aad, buffer).is_ok()
    }

    pub fn c_seal_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8]) -> Option<[u8; 16]> {
        match ChaCha20Poly1305::new(key).encrypt_in_place_detached(&short(nonce), aad, buffer) {
            Ok(tag) => Some(tag),
            Err(_) => None,
        }
    }

    pub fn c_open_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8], tag: &[u8; 16]) -> bool {
        ChaCha20Poly1305::new(key).decrypt_in_place_detached(&short(nonce), aad, buffer, tag).is_ok()
    }

    pub fn x_seal(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new(key);
        let sealed = if aad.len() == 0 { cipher.encrypt(nonce, msg) } else { cipher.encrypt_payload(nonce, msg, aad) };
        match sealed {
            Ok(sealed) => Some(sealed),
            Err(_) => None,
        }
    }

    pub fn x_open(key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let cipher = XChaCha20Poly1305::new(key);
        let opened = if aad.len() == 0 {
            cipher.decrypt(nonce, sealed)
        } else {
            cipher.decrypt_payload(nonce, sealed, aad)
        };
        match opened {
            Ok(text) => Some(text),
            Err(_) => None,
        }
    }

    pub fn x_seal_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
        XChaCha20Poly1305::new(key).encrypt_in_place(nonce, aad, buffer).is_ok()
    }

    pub fn x_open_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
        XChaCha20Poly1305::new(key).decrypt_in_place(nonce, aad, buffer).is_ok()
    }

    pub fn x_seal_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8]) -> Option<[u8; 16]> {
        match XChaCha20Poly1305::new(key).encrypt_in_place_detached(nonce, aad, buffer) {
            Ok(tag) => Some(tag),
            Err(_) => None,
        }
    }

    pub fn x_open_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8], tag: &[u8; 16]) -> bool {
        XChaCha20Poly1305::new(key).decrypt_in_place_detached(nonce, aad, buffer, tag).is_ok()
    }
}

// The number at `from`, and where the next one starts.
fn number(data: &[u8], from: usize) -> (u64, usize) {
    let mut i = from;
    let mut value: u64 = 0;
    while i < data.len() && data[i] != b' ' && data[i] != b'\n' {
        value = value * 10 + (data[i] - b'0') as u64;
        i += 1;
    }
    (value, i + 1)
}

fn main() {
    let mut passed = 0;
    let mut failed = 0;
    let path = match std::env::args().nth(1) {
        Some(path) => path,
        None => {
            println!("name the file that tests/oracle wrote");
            std::process::exit(2);
        }
    };
    let data = match std::fs::read(&path) {
        Ok(data) => data,
        Err(_) => {
            println!("cannot read {}", path);
            std::process::exit(2);
        }
    };
    let mut from = 0;
    while from < data.len() {
        let kind = data[from];
        let (key_seed, next) = number(&data, from + 2);
        let (pattern, next) = number(&data, next);
        let (seed, next) = number(&data, next);
        let (len, next) = number(&data, next);
        let (alen, next) = number(&data, next);
        let digests = cases::digests(kind, key_seed, pattern, seed, len as usize, alen as usize);
        let mut at = next;
        let mut same = true;
        for i in 0..2 {
            let (digest, after) = number(&data, at);
            same = same && digests[i] == digest;
            at = after;
        }
        if same {
            passed += 1;
        } else {
            failed += 1;
            println!("wrong: the case at byte {}", from);
        }
        from = at;
    }
    println!("vector_test: {} passed, {} failed", passed, failed);
    if failed != 0 || passed < 2 {
        std::process::exit(1);
    }
}
