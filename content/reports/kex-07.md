<!-- synchronized report: kex-07/report.md -->
Candidate: NEV-AKE
Family: Lattice (NTRU/Ring-LWE AKE)
Archive: [NEV-AKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/NEV-AKE.zip) (SHA-256: `da75005b4060167f25125cbd1a769ed872c8b6fcb770fe0827a599e44536e8e6`)

## kex-07-1: Both party identities are hard-wired to zero

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Uniform-API reference wrappers, all nine parameter sets
Discovery: Trivial
Exploitation: One copied or byte-distinct re-encoded key registration and one relayed exchange give an unknown-key-share on all nine sets; no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Every submitted `kat_test/KEX_AlgorithmInstance.c` allocates the initiator and responder identities as all-zero `SEED_BYTES` arrays. The wrappers pass those constants into responder processing and initiator key derivation for all nine profiles.

The official `KEX_AlgorithmInstance.h` API exposes no identity argument, so the wrapper had no channel through which an application could supply the modeled identities. A sound integration could instead derive stable identities from the parties' public keys; hard-wiring both to zero removes the binding entirely.

The core `ake.c` code hashes both identities into the session-key computations, and the specification's CK+ model distinguishes the session holder and peer identities `i` and `j`. The wrapper therefore collapses every deployment and every pair of parties onto one fixed identity pair instead of instantiating the protocol's modeled identity binding.

This is a confirmed integration security defect. Extended on 2026-10-17: a complete unknown-key-share now runs through the fixed API on all nine sets. GC-AKE derives `K = H(m_i, m_j, K~, i, j, M, M')` (specification Fig. 5, physical p. 19, and Algorithms 3–4, p. 20; `ake.c:29–48`). Here `M = (c_j, pk~)` and `M' = (c_i, ct~)` carry only ciphertexts and the ephemeral key. The transcript therefore does not contain the static public keys, which corrects the earlier statement that it did, and the zero identities are the only explicit peer binding. Suppose Eve registers a copy of Alice's public key, Alice initiates to Bob, and Eve tells Bob that the initiator is Eve. Bob encrypts `m_i` under the copied key, Alice decrypts it consistently, and both parties hash identical inputs. They hold the same key while Alice's peer is Bob and Bob's peer is Eve, which violates the holder and peer agreement of matching sessions (Definition 9, p. 13). With distinct identities in `i` and `j`, the two keys would differ.

The copied key does not have to be byte-identical, because the public-key decoders do not range-check coefficients. At q = 1409, `decode16` (`pack.c:140–141`) decodes `(x1 + 1409)·1409 + x0 < 2^21` as `x1 + 1409 ≡ x1`. At q = 769, the trailing `n mod 5` coefficients are read raw from 10 bits (`pack.c:329–350`), so `x + 769 < 1024` also decodes to `x`. Every tested key at q = 1409 and about 50–80% of keys at q = 769 have such a byte-distinct alias, and the alias gives the same unknown-key-share. A certification authority that rejects only byte-identical duplicates therefore does not prevent the attack. The attack still needs a certificate on a copied or re-encoded key. It recovers no key, so the Medium rating is unchanged.

### Reproducing

The zero-initialized `idi` and `idj` arrays are at lines 105–106 and 165–166
of `NEV-AKE-C1/kat_test/KEX_AlgorithmInstance.c`; the other eight reference
wrappers have the same assignments.

```sh
make -C kex-07
python3 kex-07/reproduce_uks.py
```

The script checks those wrapper lines and confirms that `ake_hash_h` has no
public-key input. It then runs 20 seeded trials per set on all nine prebuilt
libraries. Each trial runs a copied-key and a byte-distinct alias
unknown-key-share and requires equal keys. Its controls require an honest
exchange to agree, and an independently generated key or a non-congruent
re-encoding of the same coefficient to give different keys. It runs in about
a second; pass a larger trial count as the first argument.

## kex-07-2: Short responder messages reach fixed-size decryption without a length check

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine submitted NEV-AKE reference uniform-API wrappers
Discovery: Trivial
Exploitation: A short peer-supplied responder message can cause an out-of-bounds read; no secret disclosure or protocol break demonstrated
Credit: fa1c4 (University of Science and Technology of China)
Date: 2026-10-20
Original source: [NGCC harness issue 33](https://github.com/ngcc-dev/ngcc-harness/issues/33)

`kex_derive_ss_a` discards `mb_len_bytes` and passes `mb` to `ake_der_init` in all nine wrappers (`kat_test/KEX_AlgorithmInstance.c:158–173` in C1). The core splits that pointer into a fixed-size PKE ciphertext and KEM ciphertext before decrypting both (`ake.c:177–207`). A one-byte responder buffer therefore does not constrain either read. The reporter observed an AddressSanitizer error. Our source check confirms the unchecked path and scope, not the precise runtime crash or any disclosure.

### Reproducing

```sh
python3 kex-07/reproduce_short_message.py
```

The certificate traces the length discard and fixed-size decryption in all nine submitted trees. It does not execute a malformed exchange.

## kex-07-3: Re-encryption rejection-samples from coins derived from the decrypted message

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Every NEV-AKE parameter set whose `params.h` sets `ETA_R` to 9, including NEV-AKE-C1 and its compressed form; reference and AVX2 implementations. Sets with a smaller `ETA_R` (R1, R2) sample `r` without rejection
Discovery: Moderate
Exploitation: Local branch trace of a pattern that depends on the decrypted message of an attacker-supplied ciphertext; no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Each party decrypts the peer's ciphertext, derives `ρ = G(m′)` and re-encrypts to check it (`ake.c:96–106`). For the parameter sets with `ETA_R` equal to 9, the re-encryption draws its randomness with `poly_sample_r` (`owpke.c:136`), which is the rejection sampler of the specification's `Ternary1/3`: each byte of the KDF output is used only `if (x < 243)` (`sample.c:87–106,198–219`).

Which bytes are rejected is a function of `ρ`, hence of `m′`, and `m′` is the private-key decryption of a ciphertext the peer chose. A branch-trace observer therefore sees a fingerprint of the decrypted message before the comparison takes effect. The accepted values are not revealed, the effect on total time is small, and no oracle or recovery was built.

Constant-time fix (moderate): sample without rejection, or compact a fixed surplus of bytes with masks.

### Reproducing

```sh
d="kex-07/Implementations and Test_Vectors/Implementations/Reference_Implementation/NEV-AKE-C1"
grep -n 'x < 243' "$d/sample.c"; grep -n 'poly_sample_r' "$d/owpke.c"
grep -n 'ow_pke_enc_interal(cmp, m, pk, rho)' "$d/ake.c"
```

This is a source witness: the decrypt-and-verify path, the sampler call and the rejection test.

## kex-07-4: AVX2 key generation over-reads a sampler buffer and relies on an unaligned table being 32-byte aligned

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AVX2 implementation, all 9 NEV-AKE sets (table alignment); NEV-AKE-C2, -C3, -C2-c and -C3-c (sampler over-read)
Discovery: Trivial
Exploitation: Long-term and per-session key generation read up to 12 bytes past a stack array, and builds that place `NTT_Y` at 16 mod 32 crash in the first key generation; no memory corruption or disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #55](https://github.com/ngcc-dev/ngcc-harness/issues/55)

`poly_bias8_ternary` fills a `3N/8`-byte stack array `buf` (`sample.c:332`). Then, for `i < N/32`, it loads 16 bytes at `buf + 2N/8 + 4i` and uses only the low four (`:352–353`). The last three iterations read 4, 8 and 12 bytes past `buf`. The four sets whose `f` or `g` distribution has parameter 8 run it in long-term key generation (`ake.c:110`). They also run it in the initiator's ephemeral key generation in every session (`ake.c:135`). AddressSanitizer reports the 16-byte read in `kex_init_a` at all four sets; the extra bytes are discarded.

`poly.c` defines `NTT_Y` without `ALIGN(32)` (`poly.c:11,13,15,34`) but reads it with the aligned `_mm256_load_si256` (for example `:1048`) in the inversions of key generation. With the Makefile's flags and KAT program, GCC 15.2 placed `NTT_Y` at 0 mod 32 in all 9 sets. Clang 21 placed it at 16 mod 32 in 7 of 9 (all but NEV-AKE-C1 and NEV-AKE-C1-c), and each of those programs died of SIGSEGV in `poly_mont2_inverse` under `ake_party_keygen`. Adding `ALIGN(32)` to `NTT_Y` alone removed every crash.

Neither defect writes memory. The crash is a deterministic denial of service in affected builds, hence Low.

Fix: Load four bytes in the sampler tail, and declare `NTT_Y` with `ALIGN(32)` or use unaligned loads.

### Reproducing

```sh
sh kex-07/reproduce_avx2_sampler_alignment.sh
```

The script checks the cited lines and requires the AddressSanitizer read in the four sampler sets, with an AVX2 NEV-AKE-C1 exchange as the clean control. It then builds all 9 sets with an x86 Clang. Every build with `NTT_Y` at 16 mod 32 must crash, aligned builds must agree, and `ALIGN(32)` copies must agree in all 9. It takes about 30 seconds.
