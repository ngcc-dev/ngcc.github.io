<!-- synchronized report: kem-19/report.md -->
Candidate: Lore
Family: Lattice (module-LWR)
Archive: [Lore.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Lore.zip) (SHA-256: `e33130fb45a3b1e220f8043739d1396a884c0043cb4336104e67e5404c7cc725`)

## kem-19-1: Lore-512's reducible ring admits smaller quotient attacks

Severity: Medium
Status: Lead
Layer: Design
Affected: Lore-512 (Lore-L4), both SHAKE and SM3 variants
Discovery: Moderate
Exploitation: Forum's heuristic full-recovery estimate is about 2^451 classical work; not independently validated
Credit: Xu Haomeng and collaborators
Date: 2026-09-23
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/US6X74OOCAN377LPXHUOJBHR7BSOQ3EB/)

Lore-512 uses `Z_1028[x]/(x^768+1)`, where `1028 = t·q` with the specification's headline modulus `q = 257` and `t = 4`. Here `x^768+1 = (x^256+1)(x^512-x^256+1)`. The factors are coprime modulo 1028: writing `y=x^256`, their Bézout difference is `3`, which is invertible modulo 1028. Public ring equations therefore project into degree-256 and degree-512 quotient rings, and the two recovered secret projections would reconstruct the full secret by CRT. A secret with coefficients in `{-2,-1,0,1,2}` projects to coefficients bounded by 6 and 4 respectively, so the smaller instances do not lose the small-secret structure.

The forum estimates approximately 451 classical and 391 quantum bits for full recovery, below the claimed 512-bit classical level. Those figures depend on an independent-coefficient/GSA lattice model that has **not** been reproduced here and does not fully model Lore's fixed-composition secret, rounding correlations, or concrete reduction costs. This is a structurally verified parameter-selection lead, not a demonstrated full-size key recovery or a confirmed 451-bit attack.

### Follow-up Analysis

The Lore team's [first response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/KGBWR5YQU6ASUKNVUQEBNNJZ7TWZIOY4/) and [revised-parameter post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/W6XIOQDXGIUZPVKR3MZW4HZCDJEVYRMR/) concern a revised parameter set. This report continues to describe the archived Round 1 submission identified above and does not apply its factorization claim to a later set.

### Proposed fixes

The Lore team's [revised-parameter post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/W6XIOQDXGIUZPVKR3MZW4HZCDJEVYRMR/) proposes changing Lore-512 to `n=1024`, `k=2`, and `x^1024+1`, while retaining `q=257` and `t=4`, together with revised fixed-composition and BCH parameters. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-19/reproduce_ring_projection.py
```

The preflight checks exact quotient multiplication and CRT reconstruction modulo 1028 using small-secret polynomials. It does not run lattice reduction; inspect `Lore-L4/params.h` and `poly.c` in the official archive's `Lore-SHAKE` or `Lore-SM3` reference backend for the modulus, degree, and negacyclic multiplication. These sources are not needed to run the preflight.

## kem-19-2: Lore-384 and -512 emit 256-bit keys from 256-bit keygen seeds

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Lore-L3 and Lore-L4 SHAKE and SM3 reference, AVX and NEON implementations
Discovery: Trivial
Exploitation: The 32-byte shared secret directly misses the 384- and 512-bit NGCC output-length targets; offline public-key seed search costs at most 2^256 trials, and so does the key of one captured ciphertext, through H(m)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; encapsulation-side search by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-10-06
Follow-up source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 17

The submitted §3.5 (physical p. 22) openly uses 256-bit SHAKE/SM3 constructions as *temporary references* for the 384- and 512-bit sets. All twelve higher-level source trees fix `LORE_SYMBYTES=32` for hashes, seeds and shared secrets (for example `Implementations and Test_Vectors/Implementations/Reference_Implementation/Lore-SM3/Lore-L4/params.h:18`); encapsulation outputs only that many bytes (the same tree's `kem.c:118–139`, with matching paths in the other trees). The NGCC Submission Requirements §2(2) require the encapsulated key to be at least as long as its security level. Thus both submitted high-level KEM outputs miss a direct call requirement, independent of the lattice estimates.

There is also an offline secret-key ceiling. `crypto_kem_keypair_derand` passes only the first 32 bytes of its 64-byte coins to `indcpa_keypair_derand` (that tree's `kem.c:61–71`); the second half is rejection state. The PKE key generator expands that first half deterministically into the secret and public key (`indcpa.c:363–378`). Enumerating at most `2^256` first-half values and comparing generated public keys recovers a decapsulation secret for a target key. This is a concrete bound, not a completed `2^256` computation. The spec's disclosure of the temporary 256-bit instantiation is noted, but does not change the frozen candidate's targets.

Encapsulation has a third ceiling. Algorithm 17 (physical p. 21) derives `(K̄, r) = G(H(m) ‖ H(pk))` from a λ-bit `m`, but `H` has a 32-byte output, so `K̄` and `r` depend on `m` through 256 bits only (`kem.c:121–126`). `C_u` is computed from `pk` and `r` alone (Algorithm 11, physical p. 20; `indcpa.c:459–491`), and `m` enters only `C_v` (`:509`). An attacker holding `pk` and `c` can therefore guess `h`, derive `(K̄, r) = G(h ‖ H(pk))`, encrypt any message under `r` and compare `C_u` with `c`. The right guess gives `K = KDF(K̄ ‖ H(c))` (`kem.c:132–138`). This costs at most 2^256 trials per ciphertext and needs no decapsulation query. Widening only the seed and `K` would not remove it.

### Reproducing

```sh
python3 kem-19/reproduce_seed_ceiling.py
sh kem-19/reproduce_message_hash_search.sh
```

The certificate checks the twelve affected source trees and both independent 256-bit ceilings; it does not run the exhaustive search. The second script checks the derivation lines in all twelve trees. In the reference and AVX builds of both backends, it recovers the shared key from `(pk, c)` by searching the low 10 bits of `H(m)`, with the rest given. All 256 guesses one bit away from `H(m)` are rejected, and Lore-L2 serves as a control. It takes 35–70 seconds; `NGCC_LONG=1` searches 16 bits.

## kem-19-3: BCH decoding timing leaks Lore secret coefficients

Severity: High
Status: Probable
Layer: Side-channel
Affected: Lore-L2 SM3 reference implementation (reported full secret recovery); Lore-L2/L3/L4 SHAKE and SM3 reference and AVX implementations share the affected decoder paths by source inspection. NEON retains the failure, zero-syndrome, and root-search exits, but uses a different syndrome routine. Lore-L1 is excluded.
Discovery: Moderate
Exploitation: The reporter claims complete recovery of the 1024-coefficient Lore-L2 secret using about 2,200–2,940 decapsulation timing queries on STM32F4; recovery has not been independently reproduced here.
Credit: Jinnuo Li, with AI assistance
Date: 2026-10-30
Original source: [Jinnuo Li's PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EURSTLNLPYYJ3VV7JGJA5MAHNCKQMMKH/)

The [PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EURSTLNLPYYJ3VV7JGJA5MAHNCKQMMKH/) describes three timing signals in the submitted BCH decoder. In the Lore-SM3/Lore-L2 reference tree, `compute_syndromes` branches on each received-word bit and conditionally performs `2t` syndrome updates (`bch_codec.c:403–418`); Berlekamp–Massey returns when the locator degree exceeds `t` (`:476–478`); and the locator search stops once it finds the required roots (`:511–519`). `decode_bch` also exits early for zero syndromes (`:544–554`). The word is derived from the secret-dependent decryption result (`poly.c:540–578`), and the decoder runs within decapsulation (`kem.c:198`). The reporter measured whole-decapsulation differences of about ±13,208 cycles when changing a received-word bit and its error count, 305,780 cycles between decoding success and failure at the correction limit, and 31,704 cycles between zero syndromes and one error at position 507. The latter comparison includes the zero-syndrome early exit; it is not a measurement of root-search termination alone.

The post reports complete recovery of all 1,024 secret coefficients on an STM32F4 using the unmodified Lore-L2 SM3 reference implementation, with 2,936.5, 2,212.5, and 2,218 average queries for its three attacks. It also reports complete recovery on ten x86-host keys using the second signal. These results are not independently reproduced in this report, so the status is Probable. The source-level secret-dependent paths are present in the frozen code; no dependence on the ICCS placeholder hash/XOF is part of this timing mechanism. The reference and AVX `bch_codec.c` files are byte-identical across SHAKE and SM3 at L2–L4. NEON retains the early exits but replaces the per-bit syndrome branch with a secret-indexed nibble-table lookup, a different potential channel. Other levels and optimized implementations are included only by source inspection, not by measured end-to-end recovery.

### Proposed fixes

The reporter recommends implementing the syndrome, error-location, and correction steps in constant time across the affected versions. This recommendation is recorded without evaluation; the forum post does not provide a measured constant-time replacement or a Lore team response.

### Reproducing

Run `sh kem-19/reproduce_bch_work.sh` from the repository root. This exercises the frozen Lore-L2 SM3 decoder on a clean codeword, a one-error word, and a word beyond its correction radius. It checks the decoder outcomes and differing execution paths, not the reported whole-decapsulation timing deltas or key recovery. The [original forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EURSTLNLPYYJ3VV7JGJA5MAHNCKQMMKH/) gives the platforms, query counts, and measurements; it includes no reproducer or trace data.

## kem-19-4: A failed BCH-context allocation lets encapsulation succeed with a ciphertext that its recipient decapsulates to another key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Lore-256, -384 and -512 in all 18 BCH trees (reference, AVX and NEON; SM3 and SHAKE; source); run for the reference Lore-SM3 trees
Discovery: Trivial
Exploitation: If the first BCH-context allocation in a process fails, `kem_enc` returns 0 with a zero-parity ciphertext and the recipient derives a different key; no one else learns the sender's key
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FD2TDPKM3UNZMNRJJRDBE3F7SXRPINKV/)

`ensure_bch_init` stores the result of `init_bch` in the file-scope `lore_bch_ctx` without checking it (`poly.c:39`, `:48–52`). `init_bch` returns NULL when its fixed-size `calloc` of the `bch_control` structure, or a later table allocation, fails (`bch_codec.c:298–325`). `poly_encode_msg` then calls `encode_bch` with NULL (`poly.c:609–613`), which leaves the caller's zeroed parity buffer unchanged (`bch_codec.c:374–383`), so the message is encrypted with zero parity. In decapsulation, `decode_bch` returns −1 for a NULL context (`:535`) and the decoded message is zeroed (`poly.c:576–584`). The next call retries the initialisation.

We built the reference Lore-SM3 L2–L4 trees with the Makefile flags and made the first `calloc` inside the first `init_bch` call fail through `-Wl,--wrap`. In 5 of 5 runs per level, `kem_enc` returned 0, and `kem_dec` in a separate process, with or without an initialised context, returned a different key; without the injected failure every key agreed. A failure in the decapsulating process was not run.

The allocation is Lore's own and of fixed size, only the call that fails is affected, and nobody can compute the session key from public data, so this is Low under the allocation rule.

Fix: return an error from `kem_enc` and `kem_dec` when `lore_bch_ctx` is NULL.

### Reproducing

```sh
sh kem-19/reproduce_bch_init_failure.sh
```

The script checks the initialisation code in all 18 BCH trees, builds the three reference Lore-SM3 BCH trees with the Makefile flags, injects the failure only in the sending process, and compares the recipients' keys with a control run. It takes about 20 seconds.
