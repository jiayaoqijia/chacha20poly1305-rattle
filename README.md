<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">chacha20poly1305-rattle</h1>

<p align="center">
  <strong>The authenticated ciphers ChaCha20-Poly1305 and XChaCha20-Poly1305, proved correct</strong>
  <br />
  The Rust crate <a href="https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305"><code>chacha20poly1305</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20chacha20poly1305%200.11.0-7%2C236%20cases-blue" alt="tested against chacha20poly1305 0.11.0: 7,236 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305"><img src="https://img.shields.io/badge/port%20of-chacha20poly1305-dea584?logo=rust&amp;logoColor=white" alt="port of: chacha20poly1305" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and
> nobody has audited this code for security. The interface may change without notice.

Everything here is proved. The only parts of the crate that are left out are the variants with 8 and 12 rounds and the
traits of the crate `aead` ([What is missing](#what-is-missing)). Nothing is proved or measured about timing.

ChaCha20-Poly1305 seals a message with a secret key of 32 bytes: it encrypts the text with ChaCha20 and appends a tag of
16 bytes, which Poly1305 computes from the encrypted text and from additional data that stays readable. Opening checks
the tag first, and refuses a message that was changed. TLS 1.3, SSH, WireGuard and many programs use it.
XChaCha20-Poly1305 is the same with a nonce of 24 bytes, which may be picked at random.

```rust
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305};

let key = [7u8; 32]; // a real one has to be random and secret
let nonce = [9u8; 12]; // never twice with the same key
let cipher = ChaCha20Poly1305::new(&key);

// The encrypted text, and then the tag
let sealed = cipher.encrypt_payload(&nonce, b"attack at dawn", b"header").unwrap();
let opened = cipher.decrypt_payload(&nonce, &sealed, b"header").unwrap();
assert!(opened.as_slice() == b"attack at dawn");

// One bit changed, and the message is refused. The text stays as it was.
let mut text = *b"attack at dawn";
let tag = cipher.encrypt_in_place_detached(&nonce, b"header", &mut text).unwrap();
let mut changed = text;
changed[3] ^= 1;
assert!(cipher.decrypt_in_place_detached(&nonce, b"header", &mut changed, &tag).is_err());
assert!(cipher.decrypt_in_place_detached(&nonce, b"header", &mut text, &tag).is_ok());
assert!(text == *b"attack at dawn");

// A nonce of 24 bytes is long enough to be picked at random.
let long = [5u8; 24];
let sealed = XChaCha20Poly1305::new(&key).encrypt(&long, b"attack at dawn").unwrap();
```

This is the function `readme` of [`example/src/main.rt`](example/src/main.rt), and `bazel run //example` runs it.

| Claim | Basis |
|:--|:--|
| Sealing gives the ciphertext and the tag of RFC 8439, section 2.8, for every key, nonce, additional data and text; with a nonce of 24 bytes, those of draft-irtf-cfrg-xchacha-03 | **Proved** |
| Opening gives back what was sealed | **Proved** |
| Opening accepts only a message that is exactly the sealing of what it returns, under that key, nonce and additional data. Any other message is refused, and a buffer that is opened in place stays as it was | **Proved** |
| Nothing reads or writes memory that it shouldn't, nothing panics, and every call ends | **Proved**, for every input |
| It gives the same results as the Rust crate, in 7,236 cases with altered messages | **Tested** |
| Up to 1,500 bytes it is 1.6 to 3.5 times as fast as the Rust crate, and 10 to 20% slower than the crate built with AVX2 | **Measured**, on one machine |
| ChaCha20 and Poly1305 are hard to break, and the time doesn't depend on the key or the text | **No claim** |

**Related work.** Others have this cipher in Rattle too. [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb/crypto/chacha20_poly1305), of the same
authors, proves ChaCha20-Poly1305 with OpenSSL's interface, and this library uses its packages
([THIRD_PARTY.md](THIRD_PARTY.md)).
[kurokeep-rattle](https://github.com/greglum/kurokeep-rattle/tree/d0c0b38b31634c7415a20875220d88fc6dbc8d2f/crates/chacha20poly1305)
proves the results of the RFC's cipher, and
[rattle-seeds](https://github.com/apenugon/rattle-seeds/tree/4e7ee0d92c29f66f9c19b4340a8e11a98b28b30d/chacha20poly1305)
has it with eight blocks at a time. This one has the interface of the Rust crate, with XChaCha20-Poly1305, and proves
that only sealed messages open.

## Features

- `ChaCha20Poly1305` and `XChaCha20Poly1305`, with the methods of the crate: into a new vector, in place in a vector,
  and in place with the tag apart.
- Additional data of any length, and texts of up to 64 · (2^32 - 1) - 1 bytes, as in the crate.
- On every error the buffer stays as it was.
- ChaCha20 works on eight blocks at a time with AVX2 vectors, and Poly1305 on 128-bit numbers.
- No `unsafe`, no axioms, and no part that is only tested.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, [Rust](https://rustup.rs) with `cargo`, and
[Bazelisk](https://bazel.build/install/bazelisk), installed as `bazel`. Rattle has no package manager and no binary
release, so build its compiler from source first. That takes four to six hours, needs 32 GiB of memory, and has to be
done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more. Then check every proof, run the example, and compare with the Rust crate:

```bash
# Rattle, at the commit that this repository is proved with, and this repository beside it
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)
git clone https://github.com/jiayaoqijia/chacha20poly1305-rattle.git
cd chacha20poly1305-rattle

# Every proof, and the example
bazel build //...
bazel run //example

# Write the test cases with the Rust crate, and replay them with the proved program
mkdir -p tests/vectors
(cd tests/oracle && cargo run --release -- ../vectors/chacha20poly1305.txt)
bazel run //tests/vector_test -- $PWD/tests/vectors/chacha20poly1305.txt
```

The first build also checks the proofs of Rattle's standard library, which takes about half an hour on 8 cores. This
library's own proofs take a few minutes.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "chacha20poly1305_rattle")
local_path_override(module_name = "chacha20poly1305_rattle", path = "../chacha20poly1305-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@chacha20poly1305_rattle//chacha20poly1305",
    ],
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on
definitions on lists of numbers, which follow the standards:

| Definition | Follows |
|:--|:--|
| [`chacha/specs/Rfc.antt`](chacha/specs/Rfc.antt) | ChaCha20, sections 2.1 to 2.4 of [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439) |
| [`chacha/specs/XChaCha.antt`](chacha/specs/XChaCha.antt) | HChaCha20, section 2.2 of [draft-irtf-cfrg-xchacha-03](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) |
| [`poly1305/specs/Rfc.antt`](poly1305/specs/Rfc.antt) | Poly1305, section 2.5 of the RFC |
| [`chacha20_poly1305/specs/Rfc.antt`](chacha20_poly1305/specs/Rfc.antt) | The AEAD, sections 2.6 and 2.8 of the RFC |
| [`chacha20poly1305/specs/Crate.antt`](chacha20poly1305/specs/Crate.antt) | What the crate's methods give: the sealed message, its opening, and the key and nonce of XChaCha20-Poly1305 |

The last one is short. This is most of it:

```
seal key nonce aad plaintext =
    (chacha20_aead_encrypt key nonce aad plaintext).0 ++ (chacha20_aead_encrypt key nonce aad plaintext).1

unseal key nonce aad sealed =
    cond (ltb (length sealed) 16) none
      (cond (ltb (length sealed - 16) P_MAX)
        (chacha20_aead_decrypt key nonce aad (take (length sealed - 16) sealed) (drop (length sealed - 16) sealed))
        none)

subkey key nonce = hchacha20 key (take 16 nonce)
subnonce nonce = 0 ∷ 0 ∷ 0 ∷ 0 ∷ drop 16 nonce
```

```mermaid
flowchart LR
    src["<b>src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>specs</b><br/>the definitions of the RFC<br/>and the draft"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

For both ciphers, with `K` and `N` the key and the nonce, and for XChaCha20-Poly1305 `subkey K N` and `subnonce N`:

| Method | Promise |
|:--|:--|
| `new` | A cipher with this key |
| `encrypt`, `encrypt_payload` | `Ok (seal K N aad text)` if the text has fewer than `P_MAX` = 64 · (2^32 - 1) bytes, and an error otherwise. `encrypt` has no additional data |
| `decrypt`, `decrypt_payload` | `Ok` of the plaintext if `unseal` gives one, and an error otherwise. And: if it gives `Ok p`, the message is `seal K N aad p` |
| `encrypt_in_place` | The vector becomes `seal K N aad text`; on an error it stays as it was |
| `decrypt_in_place` | The vector becomes what `unseal` gives; on an error it stays as it was. And: if it succeeds, the old vector is the sealing of the new one |
| `encrypt_in_place_detached` | The buffer becomes the ciphertext of the RFC, and the tag is returned |
| `decrypt_in_place_detached` | The buffer becomes the plaintext if the tag is the RFC's tag of the buffer, and stays as it was otherwise |
| `hchacha20` | HChaCha20 of the draft's section 2.2 |

Nothing else in these functions panics, and every call ends. Two laws in
[`chacha20poly1305/specs/Lemmas.antt`](chacha20poly1305/specs/Lemmas.antt) help callers: `unseal-seal` says that
what is sealed opens, and `unseal-authentic` that only what is sealed opens. [`example`](example) uses the first in a
proof. The proof checker also computes test vectors of the RFC and of the draft from the definitions:
[`chacha20_poly1305/proofs/Vectors.antt`](chacha20_poly1305/proofs/Vectors.antt) and
[`chacha/proofs/Examples.antt`](chacha/proofs/Examples.antt).


### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definitions and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the contracts in [`chacha20poly1305/src`](chacha20poly1305/src), and the
  definitions above.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

"Only a sealed message opens" is a statement about the definitions, not about cryptography. It says that whatever
`decrypt` accepts is exactly what `encrypt` would give for the returned text. Whether somebody without the key can
make such a message is the question of Poly1305's security, which is not proved here.

The proofs say nothing about how long a call takes, and so nothing about attacks that measure it. In the source,
branches and memory accesses depend only on lengths and on whether the tag is right. That was neither proved nor
measured for the program that comes out, and a compiler may add branches. The proofs also don't say that a key is gone
from memory after use. A program can still end because it has no stack or heap left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Package | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `chacha20poly1305` | 194 | 213 | 257 |
| `chacha20_poly1305` | 79 | 69 | 203 |
| `chacha` | 343 | 225 | 1,177 |
| `poly1305` | 117 | 80 | 621 |
| All | 733 | 587 | 2,258 |

The packages `chacha`, `poly1305` and `chacha20_poly1305` come from openssl-rattle. New here are HChaCha20 in
`chacha` and the package `chacha20poly1305`. Most of its proofs are about opening in place: a refused message gets
its tag back, and so the buffer is as it was.

## Design

```mermaid
flowchart LR
    key["key, nonce of 24"] --> h["<b>HChaCha20</b><br/>key from the first 16 bytes"]
    h --> aead
    k12["key, nonce of 12"] --> aead["<b>ChaCha20-Poly1305</b><br/>RFC 8439, section 2.8"]
    aead --> c["<b>ChaCha20</b><br/>block 0: key for Poly1305<br/>blocks 1 on: the text"]
    aead --> p["<b>Poly1305</b><br/>tag of the additional data,<br/>the ciphertext and the lengths"]
    aead --> out["ciphertext ++ tag"]
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    class h,aead,c,p step
    class out done
```

The methods of both ciphers call the same few functions with a key and a nonce of 12 bytes. For XChaCha20-Poly1305
those are the key that HChaCha20 makes from the first 16 bytes of the nonce, and 4 zeros with the last 8 bytes.
Opening checks the tag before it decrypts, and compares all 16 bytes whatever they are. To open a vector in place, its
last 16 bytes are cut off as the tag; if the tag is wrong, they are appended again.

## API

| Part | Available |
|:--|:--|
| `ChaCha20Poly1305`, `XChaCha20Poly1305` | `new`, `encrypt`, `encrypt_payload`, `decrypt`, `decrypt_payload`, `encrypt_in_place`, `decrypt_in_place`, `encrypt_in_place_detached`, `decrypt_in_place_detached` |
| `Error` | A message was refused, or a text is too long |
| `chacha::hchacha20` | The function that XChaCha20 makes its key with |

### What is missing

- `ChaCha8Poly1305`, `ChaCha12Poly1305`, `XChaCha8Poly1305` and `XChaCha12Poly1305` of the feature
  `reduced-round`.
- The traits of the crate `aead` (`Aead`, `AeadInOut`, `KeyInit`), the type `Payload`, `Buffer` for other types
  than `Vec<u8>`, and the methods with two buffers (`_inout`).
- Making keys and nonces at random (`generate`, the features `getrandom` and `rand_core`), and erasing keys with
  `zeroize`.

### What differs

- The methods belong to the ciphers, and not to traits, so no trait has to be imported. Keys and nonces are arrays.
- The crate's `encrypt(&nonce, Payload { msg, aad })` is `encrypt_payload(&nonce, msg, aad)` here, and its
  `encrypt(&nonce, msg)` is `encrypt(&nonce, msg)`. The same holds for `decrypt`.
- The program needs AVX2, as every Rattle program does. The crate looks for it when the program runs.

## Use it with an AI model

[`skills/chacha20poly1305-rattle`](skills/chacha20poly1305-rattle/SKILL.md) is a skill for Claude Code and other tools
that read [Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each
method promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/chacha20poly1305-rattle
/plugin install chacha20poly1305-rattle@chacha20poly1305-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
cp -r skills/chacha20poly1305-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Store these records encrypted with XChaCha20-Poly1305 and a random nonce for each, and prove that reading a record
> back gives the record that was stored.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`chacha20poly1305`](chacha20poly1305) | The interface of the crate, with its contracts, definitions and proofs |
| [`chacha20_poly1305`](chacha20_poly1305) | The AEAD of RFC 8439 |
| [`chacha`](chacha) | ChaCha20 and HChaCha20 |
| [`poly1305`](poly1305) | Poly1305 |
| [`example`](example) | A small program with a contract and its proof, to start from |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes test cases with the Rust crate |
| [`tests/vector_test`](tests/vector_test) | The proved program that replays them |
| [`bench`](bench) | The benchmarks, here and in Rust |

Each package has `src` for the code, `specs` for the definitions and `proofs` for the proofs.

## Tests

The proved program replays 7,236 cases, and compares what it gets with what the Rust crate 0.11.0 gave. A case has a
seed for the key and the nonce, a text, additional data, and two numbers, one for each cipher. Each number covers the
sealed message, its opening, and the openings of altered messages: one bit changed in the text or the tag, a message cut
short, other additional data, another nonce and another key. A third of the cases each use the methods into a vector,
in place in a vector, and with the tag apart. The lengths are all up to 600, 4,095 to 4,097, 16 KiB, 1 MiB and 3
bytes, and 600 random ones up to 16 KiB. The additional data has up to 5,000 bytes. The [quickstart](#quickstart) has
the commands.

<details>
<summary><b>Sixteen planted bugs, and the build refused each of them</b></summary>

A contract can be proved and still say too little. As a check on that, these bugs were planted one at a time:

- `fits` allows a text of 64 * (2^32 - 1) bytes
- `fits` refuses the last block too
- `open_detached` accepts a wrong tag
- `seal_vec` keeps 15 bytes of the tag
- `open_vec` refuses a message with an empty text
- `open_in_place` leaves out the tag after a refusal
- `seal_in_place` appends the tag twice
- `subnonce` takes the nonce from byte 15
- `subkey` takes the wrong 16 bytes
- `hchacha20` has 18 rounds
- `hchacha20` takes a word of the nonce twice
- `encrypt_payload` swaps the text and the additional data
- `decrypt_in_place_detached` forgets the additional data
- `XChaCha20Poly1305` opens with the key itself
- `XChaCha20Poly1305::decrypt` uses the nonce of ChaCha20
- `encrypt_in_place_detached` returns a tag of zeros

Some proofs name the steps of the code, so a build also refuses a change there that does no harm. Each bug was
therefore read against its contract too, and breaks it.

</details>

## Benchmarks

The lower the better. `Rust` is `chacha20poly1305` 0.11.0, compiled by rustc 1.97 with LTO. It looks for AVX2 when it
runs. The last column lets the rest of the Rust program use AVX2 too, as Rattle always does.

| What | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| `encrypt_in_place_detached`, 16 bytes | 605 ns | 1,566 ns | **517 ns** |
| `encrypt_in_place_detached`, 64 bytes | 629 ns | 2,198 ns | **545 ns** |
| `encrypt_in_place_detached`, 256 bytes | 764 ns | 2,243 ns | **676 ns** |
| `encrypt_in_place_detached`, 1 KiB | 1.52 µs | 2.93 µs | **1.41 µs** |
| `encrypt_in_place_detached`, 1,500 bytes | 2.51 µs | 3.93 µs | **2.20 µs** |
| `encrypt_in_place_detached`, 16 KiB | 20.4 µs | 18.5 µs | **17.0 µs** |
| `decrypt_in_place_detached`, refusing 1,500 bytes | 1.24 µs | 2.69 µs | **948 ns** |
| `encrypt_payload`, 1,500 bytes | 2.56 µs | 4.04 µs | **2.31 µs** |
| `decrypt_payload`, 1,500 bytes | 2.51 µs | 4.09 µs | **2.35 µs** |
| XChaCha20-Poly1305, 64 bytes | 854 ns | 2,362 ns | **698 ns** |
| XChaCha20-Poly1305, 16 KiB | 19.3 µs | 17.8 µs | **16.6 µs** |

Each call makes a new cipher from the key, in both programs. For 16 KiB that is 0.8 GB/s here and 0.9 GB/s in Rust,
and 1 GB/s in Rust with AVX2 everywhere. This crate's Poly1305 works on 128-bit numbers, one block of 16 bytes at a
time, without vectors.

These are the best of 27 runs on a shared cloud machine (AMD EPYC 7B12), so small differences mean little.
`bazel run //bench` and `cargo run --release` in `bench/rust` time the same source.

## FAQ

### Which nonce do I take?

One that never comes twice with the same key. If it does, whoever sees both messages learns the xor of their texts, and
can forge tags for that key and nonce. With 12 bytes, count the messages. With 24 bytes, random ones are safe in
practice. Nothing here checks it.

### What does "an altered message is refused" mean here?

`decrypt` gives a plaintext only if the message is exactly the sealing of that plaintext, with this key, nonce and
additional data. A message with a changed byte, a cut message, or one with other additional data is refused unless it
happens to be such a sealing too. That would mean a forged tag, which Poly1305 makes very unlikely, but which isn't
proved impossible: no proof here is about cryptography.

### How long may a text be?

Fewer than 64 · (2^32 - 1) bytes, nearly 256 GiB, as in the crate. The RFC allows exactly that many as well. Additional
data may have any length.

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `chacha20poly1305` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //chacha20poly1305:chacha20poly1305.dev` is faster than a
build and lists the goals that are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/chacha20poly1305-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

chacha20poly1305-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study,
change and share it. If you distribute a program that contains it, that program has to be under a compatible license,
with its source.

ChaCha20 and Poly1305 are by Daniel J. Bernstein. The interface follows
[`chacha20poly1305`](https://github.com/RustCrypto/AEADs/tree/master/chacha20poly1305), copyright 2019-2026 The
RustCrypto Project Developers, which is under the MIT or Apache-2.0 license, as you choose. The packages `chacha`,
`poly1305` and `chacha20_poly1305` come from [openssl-rattle](https://github.com/jiayaoqijia/openssl-rattle/tree/43cc3746b402e8f8d1c53a0adc402b763df2dcdb), whose Poly1305 follows OpenSSL (Apache License
2.0). [THIRD_PARTY.md](THIRD_PARTY.md) says what comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
