// Copyright 2026 The chacha20poly1305-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

#[path = "../../src/times.rs"]
mod times;

/// What `times.rs` uses, over the Rust crate.
mod api {
    use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

    fn short(nonce: &[u8; 24]) -> [u8; 12] {
        nonce[..12].try_into().unwrap()
    }

    fn long(nonce: &[u8; 24]) -> [u8; 24] {
        *nonce
    }

    macro_rules! cipher {
        (
            $seal:ident, $open:ident, $seal_in:ident, $open_in:ident, $seal_d:ident, $open_d:ident, $cipher:ty, $n:ident
        ) => {
            pub fn $seal(key: &[u8; 32], nonce: &[u8; 24], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
                let cipher = <$cipher>::new(&(*key).into());
                let n = $n(nonce);
                if aad.is_empty() {
                    cipher.encrypt(&n.into(), msg).ok()
                } else {
                    cipher.encrypt(&n.into(), Payload { msg, aad }).ok()
                }
            }

            pub fn $open(key: &[u8; 32], nonce: &[u8; 24], sealed: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
                let cipher = <$cipher>::new(&(*key).into());
                let n = $n(nonce);
                if aad.is_empty() {
                    cipher.decrypt(&n.into(), sealed).ok()
                } else {
                    cipher.decrypt(&n.into(), Payload { msg: sealed, aad }).ok()
                }
            }

            pub fn $seal_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
                <$cipher>::new(&(*key).into()).encrypt_in_place(&$n(nonce).into(), aad, buffer).is_ok()
            }

            pub fn $open_in(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut Vec<u8>) -> bool {
                <$cipher>::new(&(*key).into()).decrypt_in_place(&$n(nonce).into(), aad, buffer).is_ok()
            }

            pub fn $seal_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8]) -> Option<[u8; 16]> {
                let cipher = <$cipher>::new(&(*key).into());
                cipher.encrypt_in_place_detached(&$n(nonce).into(), aad, buffer).ok().map(|tag| tag.into())
            }

            pub fn $open_d(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], buffer: &mut [u8], tag: &[u8; 16]) -> bool {
                let cipher = <$cipher>::new(&(*key).into());
                cipher.decrypt_in_place_detached(&$n(nonce).into(), aad, buffer, &(*tag).into()).is_ok()
            }
        };
    }

    cipher!(c_seal, c_open, c_seal_in, c_open_in, c_seal_d, c_open_d, ChaCha20Poly1305, short);
    cipher!(x_seal, x_open, x_seal_in, x_open_in, x_seal_d, x_open_d, XChaCha20Poly1305, long);
}

fn main() {
    times::all();
}
