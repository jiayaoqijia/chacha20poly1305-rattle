// Copyright 2026 The chacha20poly1305-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times the ciphers. This file also compiles against the Rust crate `chacha20poly1305`, with which it compares: see
// README.md.

use crate::api::*;
use std::hint::black_box;
use std::time::Instant;

fn line(name: &str, best: u64, rounds: u64) {
    let hundredths = best * 100 / rounds;
    println!("{:<40} {:>10}.{:02} ns", name, hundredths / 100, hundredths % 100);
}

// The best of 9 runs of `rounds` calls.
macro_rules! time {
    ($name:expr, $rounds:expr, $body:expr) => {{
        let rounds: u64 = $rounds;
        let mut best = u64::MAX;
        for _ in 0..9 {
            let start = Instant::now();
            for _ in 0..rounds {
                $body;
            }
            best = best.min(start.elapsed().as_nanos() as u64);
        }
        line($name, best, rounds);
    }};
}

pub fn all() {
    let key = black_box([7u8; 32]);
    let nonce = black_box([9u8; 24]);
    let aad = black_box([3u8; 13]);
    let mut data = vec![1u8; 16384];

    println!("ChaCha20Poly1305, encrypt_in_place_detached");
    for (name, len, rounds) in [
        ("  16 bytes", 16, 200_000),
        ("  64 bytes", 64, 200_000),
        ("  256 bytes", 256, 100_000),
        ("  1024 bytes", 1024, 50_000),
        ("  1500 bytes", 1500, 50_000),
        ("  16384 bytes", 16384, 4_000),
    ] {
        time!(name, rounds, {
            black_box(c_seal_d(&key, &nonce, &aad, black_box(&mut data[..len])));
        });
    }
    let mut buffer = data.clone();
    let tag = c_seal_d(&key, &nonce, &aad, &mut buffer[..1500]).unwrap();
    time!("decrypt_in_place_detached, refused, 1500 bytes", 50_000, {
        black_box(c_open_d(&key, &nonce, &aad, black_box(&mut data[..1500]), &tag));
    });
    let message = data[..1500].to_vec();
    time!("encrypt into a vector, 1500 bytes", 50_000, {
        black_box(c_seal(&key, &nonce, black_box(&message), &aad));
    });
    let sealed = c_seal(&key, &nonce, &message, &aad).unwrap();
    time!("decrypt into a vector, 1500 bytes", 50_000, {
        black_box(c_open(&key, &nonce, black_box(&sealed), &aad));
    });
    time!("XChaCha20Poly1305, 64 bytes", 200_000, {
        black_box(x_seal_d(&key, &nonce, &aad, black_box(&mut data[..64])));
    });
    time!("XChaCha20Poly1305, 16384 bytes", 4_000, {
        black_box(x_seal_d(&key, &nonce, &aad, black_box(&mut data[..])));
    });
    black_box(&data);
}
