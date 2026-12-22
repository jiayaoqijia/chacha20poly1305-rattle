---
name: chacha20poly1305-rattle
description: "Use chacha20poly1305-rattle, the proved authenticated ciphers ChaCha20-Poly1305 (RFC 8439) and XChaCha20-Poly1305 for Rattle. Use when Rattle code (.rt files) seals or opens messages, encrypts with a tag, uses `ChaCha20Poly1305`, `XChaCha20Poly1305` or `hchacha20`, when porting Rust code that uses the `chacha20poly1305` crate, or when a proof has to say what a sealed message is or that an altered one is refused."
license: GPL-3.0-only
---

# chacha20poly1305-rattle

ChaCha20-Poly1305 of RFC 8439 and XChaCha20-Poly1305 of draft-irtf-cfrg-xchacha-03, with the methods of the Rust crate
`chacha20poly1305`. Their contracts are proved from the standards' definitions, so your own proofs can build on them.

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `chacha20poly1305-rattle`. If there is none, clone
   `https://github.com/jiayaoqijia/chacha20poly1305-rattle.git` beside the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "chacha20poly1305_rattle")
   local_path_override(module_name = "chacha20poly1305_rattle", path = "../chacha20poly1305-rattle")
   ```

3. Add `"@chacha20poly1305_rattle//chacha20poly1305"` to the `deps` of the target in `BUILD.bazel`, beside
   `"@rattle//library/std"`.

[`example`](../../example) is a whole program with a contract and its proof. Copy from it, since every build of the
library checks it.

## Before you use it

Tell the user about these, if they matter for the task:

- **A nonce must never come twice with the same key.** Nothing checks it. Count nonces of 12 bytes up. Random ones need
  the 24 bytes of `XChaCha20Poly1305`.
- **"Only a sealed message opens" is about the definitions.** It doesn't prove that a tag is hard to forge.
- **Nothing is proved or measured about time, and keys aren't erased.** Nobody has audited the code.

## Call it

```rattle
use chacha20poly1305::{ChaCha20Poly1305, Error, XChaCha20Poly1305};

let cipher = ChaCha20Poly1305::new(&key);                       // key: [u8; 32]
let sealed = cipher.encrypt_payload(&nonce, text, aad)?;        // nonce: [u8; 12]; ciphertext ++ tag
let text = cipher.decrypt_payload(&nonce, &sealed, aad)?;       // Err(Error) if anything was changed
let sealed = cipher.encrypt(&nonce, text)?;                     // no additional data

cipher.encrypt_in_place(&nonce, aad, &mut vec)?;                // vec: Vec<u8>, gets the tag appended
cipher.decrypt_in_place(&nonce, aad, &mut vec)?;                // unchanged on an error
let tag = cipher.encrypt_in_place_detached(&nonce, aad, &mut buf)?;     // buf: &mut [u8]
cipher.decrypt_in_place_detached(&nonce, aad, &mut buf, &tag)?;

XChaCha20Poly1305::new(&key).encrypt(&long, text)?;            // long: [u8; 24], the same methods
```

- The crate's `encrypt(&nonce, Payload { msg, aad })` is `encrypt_payload(&nonce, msg, aad)` here.
- Texts of 64 * 0xffff_ffff bytes or more are refused with `Err(Error)`.
- The methods belong to the types, so no trait has to be imported.

## Prove with it

`Rattle.chacha20poly1305.specs` has the definitions, on lists of bytes. A contract sees a cipher as its key.

| Word | Meaning |
|:--|:--|
| `seal key nonce aad text` | The ciphertext and then the tag, as `encrypt` gives them |
| `unseal key nonce aad sealed` | `some text` if the message opens, else `none` |
| `chacha20_aead_encrypt key nonce aad text` | The pair of ciphertext and tag, RFC 8439 section 2.8 |
| `chacha20_aead_decrypt key nonce aad ciphertext tag` | `some text` if the tag is right |
| `subkey key nonce`, `subnonce nonce` | The key and the nonce of 12 bytes that XChaCha20-Poly1305 uses |
| `P_MAX` | 64 * (2^32 - 1). Texts must be shorter |

| After | The fact is |
|:--|:--|
| `ChaCha20Poly1305::new(&key)` | `result ≡ key.now` |
| `c.encrypt_payload(&n, text, aad)` | `sealed`: if `length text.now < P_MAX`, `result ≡ Ok (seal c n aad text)`. `refused`: otherwise `Err` |
| `c.decrypt_payload(&n, sealed, aad)` | `opened`: `elim (unseal c n aad sealed) [ some p ↦ result ≡ Ok p ∣ none ↦ result ≡ Err _ ]`. `authentic`: `result ≡ Ok p → sealed ≡ seal c n aad p` |
| XChaCha20Poly1305 | The same, with `subkey c n` and `subnonce n` in place of `c` and `n` |

`Rattle.chacha20poly1305.specs.Lemmas` has the laws that callers need:

| Lemma | Says |
|:--|:--|
| `unseal-seal key nonce aad text fits` | What was sealed opens to the text |
| `unseal-authentic key nonce aad sealed text opened` | What opens is a sealing |
| `same-is`, `length-tag` | Tags are compared by equality, and have 16 bytes |

[`example/proofs/Lib.antt`](../../example/proofs/Lib.antt) proves that sealing and then opening gives the text back,
with `unseal-seal`. To use `opened`, show what `unseal` gives, and then split on it with a lemma by clauses, as
`opened-is` there does.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about half an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
