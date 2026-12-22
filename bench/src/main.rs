// Copyright 2026 The chacha20poly1305-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

mod times;

/// What `times.rs` uses, over the proved library.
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

fn main() {
    times::all();
}
