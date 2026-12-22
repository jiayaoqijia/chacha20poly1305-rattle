# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## The Rust crate `chacha20poly1305`

Copyright 2019-2026 The RustCrypto Project Developers, under the [MIT](licenses/chacha20poly1305/LICENSE-MIT) or
[Apache-2.0](licenses/chacha20poly1305/LICENSE-APACHE) license, as you choose.

| Files | Follow |
|:--|:--|
| `chacha20poly1305/src` | The interface of version 0.11.0 and of the crate [`aead`](https://github.com/RustCrypto/traits) 0.6: the names, what each method does, which texts are too long, and that a buffer stays as it was on an error |

`tests/oracle` and `bench/rust` depend on the crate, and `cargo` downloads it. No copy of it is in this repository.

## openssl-rattle and chacha20-rattle

The packages `chacha`, `poly1305` and `chacha20_poly1305`, with their definitions and proofs, are copied from
[openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb) at commit `43cc374`, which is under the GPL-3.0 too. Their files keep their notices: the code of
`poly1305/src` is a modified port of OpenSSL's `crypto/poly1305/poly1305.c`, and `chacha/src/lib.rt` follows the
interface of `crypto/chacha/chacha_enc.c`. Both are copyright The OpenSSL Project Authors, under the
[Apache License 2.0](licenses/openssl/LICENSE). openssl-rattle's ChaCha20 comes from
[chacha20-rattle](https://github.com/jiayaoqijia/chacha20-rattle/tree/288cc4bf2f41279cfc2f8fa718a7e54530a24894), whose
interface follows the Rust crate `chacha20` ([MIT](licenses/chacha20/LICENSE-MIT) or
[Apache-2.0](licenses/chacha20/LICENSE-APACHE)).

New in those packages here: `chacha/src/extended.rt`, `chacha/specs/XChaCha.antt`, the proof
`extended-hchacha20-returns` in `chacha/proofs/Lib.antt` and the test vector `new_key` in
`chacha/proofs/Examples.antt`. They follow HChaCha in chacha20-rattle at commit `288cc4b`, for 20 rounds. The rest
is unchanged, but for the paths in `chacha20_poly1305/BUILD.bazel`.

## The definitions

The definitions follow [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) by Yoav Nir and Adam Langley, and for the
longer nonce the expired draft [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03)
by Scott Arciszewski. The proofs and `example/src/main.rt` have some of their test vectors. ChaCha20 and Poly1305 are
by Daniel J. Bernstein.

## The random numbers of the tests

`tests/vector_test/src/bytes.rs` has SplitMix64, by Sebastiano Vigna, which is in the public domain.

## Needed to build

[Rattle](https://github.com/anthropics/rattle) and its standard library are under the Apache License 2.0. They aren't
part of this repository, but a program that you build contains parts of them.
