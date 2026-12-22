# What the proofs show

Rattle checks a proof about each program that it builds. This page says what the proofs here claim, what they rest on
and what they leave open. Rattle's own [threat
model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
has the details.

Every part of the library is proved. No part is only tested.

## What is proved

**Sealing gives what the standards define.** The ciphertext and the tag are those of the AEAD of RFC 8439, section 2.8,
for every key, nonce, additional data and text that is shorter than 64 · (2^32 - 1) bytes. With a nonce of 24 bytes,
they are those of XChaCha20-Poly1305 in draft-irtf-cfrg-xchacha-03: the RFC's AEAD with the key that HChaCha20 makes,
and a nonce of 4 zeros and the last 8 bytes. The contracts are in [`chacha20poly1305/src`](chacha20poly1305/src), and
the definitions in the folders `specs`.

**Opening gives back what was sealed** (`unseal-seal` in
[`chacha20poly1305/specs/Lemmas.antt`](chacha20poly1305/specs/Lemmas.antt)).

**Opening accepts nothing else.** If `decrypt`, `decrypt_payload` or `decrypt_in_place` succeeds, the message was
exactly the sealing of the returned text, under the same key, nonce and additional data. `decrypt_in_place_detached`
succeeds only if the tag is the RFC's tag of the buffer. A buffer that is refused stays as it was, and is never
decrypted.

**Texts that are too long are refused**, with an error and no change, and nothing else panics. Every call ends.

**Every program that Bazel builds here has no undefined behaviour, whatever its input.** Those are the ones in
`example`, `tests/vector_test` and `bench`. None reads or writes out of bounds, or uses freed or uninitialised memory.

- The proof covers a program with every crate below it, and with Rattle's standard library.
- It reaches down to the x86-64 executable.
- No crate uses `unsafe` or calls foreign code. None sets `proved = False`, lists modules as `unproved` or adds an
  axiom.

A program of yours that uses the library needs its own build, and gets its own proof.

## What is not proved

| Question | What there is instead |
|:--|:--|
| Can somebody without the key forge a tag? | Nothing. The proofs say that only a sealing opens, not that a sealing is hard to make. That is the security of Poly1305, which many have studied, and which isn't proved here or in the RFC |
| Are ChaCha20 and Poly1305 hard to break? | Nothing, as above |
| Is a nonce used twice with the same key? | Nothing checks it. If it happens, the xor of the two texts is open, and tags for that nonce can be forged |
| Does the time depend on the key or the text? | In the source, branches and memory accesses depend only on lengths and on whether the tag is right, and the tag is compared in all its 16 bytes. Nothing about time is proved or measured, and a compiler may add branches that the source doesn't have |
| Is the key erased from memory? | No. The Rust crate can do that with its feature `zeroize` |
| Is it fast? | [Benchmarks](README.md#benchmarks), and nothing is proved |
| Does it behave as the Rust crate does? | The tests give the same results, with altered messages too. The contracts say nothing of the crate |
| Can a program run out of memory or stack? | Nothing. Either one ends the program, and the theorem allows that |

## What the proofs rest on

- **The definitions.** They follow the RFC and the draft, and are a few pages in all. The proof checker computes test
  vectors of both from them: `chacha/proofs/Examples.antt`, `poly1305/proofs/Vectors.antt` and
  `chacha20_poly1305/proofs/Vectors.antt`.
- **The contracts.** A proof shows that the code does what they say, not that they say what you want.
- **AnTT**, which checks the proofs. It is new.
- **Rattle's front end**, which turns the source into the form that the proofs are about. It isn't proved correct, and
  is known to compile some programs wrongly. Such a program still gets its proof, but of something other than what the
  source says. The tests run a program that was proved, so they would show a wrong result.
- **The definitions of Rattle**: what that form means, the logic, and the contracts of the standard library, with those
  of its vectors and of `Vec`.
- **The machine model**: an x86-64-v3 processor and Linux, as Rattle describes them.
- **The build**: Rattle's own executable, Bazel and its caches.

## Known problems

- Rattle is a research preview. Its authors list known holes, such as stale proof caches, and expect more.
- The proofs were checked with commit `3237c1496` of Rattle only, and on one kind of machine.
- The last check reused the caches of earlier builds on the same machine.

## Check it yourself

The [quickstart](README.md#quickstart) has the steps. Trust Bazel's exit status: `bazel build //...` ends with 0 only
if every proof was accepted. If any axiom was used, Rattle prints it and lists it in `NAME.verdict.axioms`. There
should be none.
