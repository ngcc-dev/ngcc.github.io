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
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independently reported earlier by Make (Ke Ma); encapsulation-side search by Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-10-06
Follow-up source: [Make's 2026-10-06 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4RWZOPBSIS36MSN5LHFQV676DD6NNWQN/), posted before this entry was filed; [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 17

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

## kem-19-5: Decapsulation stores and multiplies at the secret positions of s

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Lore-L1 to -L4, SHAKE and SM3; reference, AVX and NEON implementations (all 24 trees by source); memcheck run on the eight reference sets
Discovery: Trivial
Exploitation: Local cache or address trace of the long-term secret's support on every decapsulation; no key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #218](https://github.com/ngcc-dev/ngcc-harness/issues/218)

Lore keeps the T-ring part of the secret `s` in sparse form, as `pos[]`, `val[]` and `n_coeffs` per polynomial (`poly.h:42–44`), and every decapsulation turns it back into memory accesses at those positions. `unpack_sk` writes `t_poly.coeffs[pos[j]] = val[j]` (`indcpa.c:217–218`, Lore-SHAKE/Lore-L1 reference; the same at every level). At Lore-L1, `indcpa_dec` multiplies by `s` with `poly_sparse_mul_modt` (`polyvec.c:175–178`), which adds a 512-entry row into `c_tmp[degree + j]` with `degree = pos[i]` (`poly.c:122–133`). At Lore-L2 to -L4, `poly_from_sparse` writes `r->coeffs[s->pos[i]]` before the Toom–Cook product (`poly.c:63–67`, called from `polyvec.c:186, 192`). For two or more polynomials, `n_coeffs` also sets a loop bound and a `memcpy` length (`indcpa.c:193–195, 217`).

With the secret key marked undefined, Valgrind memcheck on builds with the Makefile's `-O3 -fomit-frame-pointer` reports secret-dependent addresses in `unpack_sk` (`indcpa.c:218`) at all eight reference sets, in `poly_sparse_mul_modt` (`poly.c:132`) at Lore-L1, and in `poly_from_sparse` (`poly.c:66`) at Lore-L2 to -L4, for an honest and a tampered ciphertext. The same run with nothing marked secret reports none. The pattern is fixed per key and repeats on every call, so the observer is a local cache or address tracer. No channel was measured and nothing was recovered.

Fix: Expand the T-part with a fixed-address scan (for each of the n slots, select `val[j]` with a mask when `pos[j]` equals the slot), or store it densely, and use the dense product at Lore-L1 as well.

### Reproducing

```sh
sh kem-19/reproduce_sparse_secret_ct.sh
NGCC_LONG=1 sh kem-19/reproduce_sparse_secret_ct.sh
```

The script checks the cited lines in all 24 trees, builds Lore-SHAKE-L1 and -L2 with the Makefile flags, runs memcheck with the secret key marked undefined and requires the reports above, with an unmarked control that reports none. It takes about 7 seconds; `NGCC_LONG=1` runs all eight reference sets in about 30 seconds.

## kem-19-6: The fixed-weight sampler rejects and indexes on secret coins

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Lore-L1 to -L4, SHAKE and SM3; reference, AVX and NEON implementations (`sampler.c` identical in all 24 trees); key generation, encapsulation and decapsulation's re-encryption; memcheck run on the eight reference sets
Discovery: Moderate
Exploitation: Local branch or cache trace of the coins of key generation and encapsulation, and of the re-encryption of an attacker-chosen ciphertext; no recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #218](https://github.com/ngcc-dev/ngcc-harness/issues/218)

The specification selects the positions and values of the fixed-weight secrets with "a constant-time algorithm (e.g., based on rejection sampling or a fixed-weight encoding)" (expandS, physical p. 22). `sample_fixed_weight` is a Fisher–Yates shuffle with rejection. It draws 16-bit values until `(uint16_t)m >= current_len` (`sampler.c:58–69`), reads and swaps `positions[choice_idx]` (`:74`, `:77`) and writes `coeffs[local_pos]` (`:88–93`), all from PRF output of its seed. It samples `s` in key generation (`indcpa.c:378`) and `s′` in encryption (`:459`). Decapsulation re-encrypts with coins `G(H(μ′) ‖ H(pk))` of the decrypted message (`kem.c:198–205`), so for a tampered ciphertext the pattern depends on the private decryption. The positions of `s′` then address the sparse product in `indcpa_enc` in the same way as the secret key's positions do in decryption.

With the secret key marked undefined, memcheck at the Makefile flags reports the rejection branch (`sampler.c:69`) and the coin-indexed load (`:74`) inside `kem_dec`, from `indcpa_enc` (`indcpa.c:459`) in `crypto_kem_dec` (`kem.c:205`), at all eight reference sets, for an honest and a tampered ciphertext; an unmarked run reports none. A sampler call expects about 0.7 rejections at Lore-L1 and 27.5 at Lore-L4. A rejection costs a few instructions, so the observer is a local branch or cache tracer. No timing channel was measured and nothing was recovered.

Fix: Use a fixed-work fixed-weight sampler, for example a constant-time sort of values tagged with the coefficient pattern, or draw a fixed surplus and select with masks.

### Reproducing

```sh
sh kem-19/reproduce_sparse_secret_ct.sh
```

The same script requires the two sampler reports in `kem_dec` and the clean unmarked control; `NGCC_LONG=1` covers all eight reference sets.

## kem-19-7: Secret-key unpacking branches on bytes equal to 0xFF

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Lore-L1 to -L4, SHAKE and SM3; reference, AVX and NEON implementations (all 24 trees by source); memcheck run on the eight reference sets
Discovery: Trivial
Exploitation: Local branch or cache trace of which NTT-domain coefficients of the long-term secret equal 255 or 256, on every decapsulation; no recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #218](https://github.com/ngcc-dev/ngcc-harness/issues/218)

The secret key stores the q-part of `s` (q = 257, NTT domain) as one byte per coefficient: 0xFF marks 255 or 256, and the distinguishing bit goes to an overflow stream (`lore_poly_pack_q_split`, `poly.c:861–887` in Lore-SHAKE-L1 and -L2; the `poly.c` lines are one earlier in the SM3 trees and two earlier in Lore-SHAKE-L3 and -L4). On every decapsulation, `unpack_sk` (`indcpa.c:213`) calls `lore_poly_unpack_q_split`, which tests `if (byte == 0xFF)` for each coefficient and then reads `overflow_buf[*overflow_bit_pos / 8]` at a position counted from the earlier escapes (`poly.c:902–911`).

With the secret key marked undefined, memcheck at the Makefile flags reports the branch (`poly.c:905`) inside `kem_dec` at all eight reference sets; an unmarked run reports none. A branch tracer learns the positions of the escaped coefficients, about 2·n/257 per polynomial, and the overflow read reveals how many came before. The pattern is fixed per key. No channel was measured and nothing was recovered.

Fix: Store nine bits per coefficient, or unpack with masks and a masked prefix count of escapes.

### Reproducing

```sh
sh kem-19/reproduce_sparse_secret_ct.sh
```

The same script requires the branch report and the clean control; `NGCC_LONG=1` covers all eight reference sets.

## kem-19-8: A failed allocation in Lore's SM3 XOF makes key generation return one fixed key pair

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Lore-128, -256, -384 and -512 with the SM3 backend in the reference, AVX and NEON trees (identical `sm3_xof.c`; reference and AVX run, NEON by source); the SHAKE trees do not allocate
Discovery: Moderate
Exploitation: If Lore's own 33-byte allocation fails during key generation, `kem_keygen` returns 0 with a working key pair that is the same for every DRBG seed, so anyone who builds that key pair reads every session sent to it; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #191](https://github.com/ngcc-dev/ngcc-harness/issues/191)

Algorithm 7 derives `(seedA, seed_sk) ← H_gen(seed)` from a fresh seed (physical p. 18). In the SM3 trees `H_gen` is `sm3_xof256` (`indcpa.c:374`). It copies its input into a buffer from Lore's own `malloc(inlen + 1)` to prepend a domain tag (`sm3_xof.c:39–44`), and when that allocation fails it writes zeros to its output and returns `void` (`:102–106`). `crypto_kem_keypair_derand` returns 0 unconditionally (`kem.c:60–74`), so the status check in `kem_keygen` (`KEM_AlgorithmInstance.c:70–73`) never fires. With `seedA` and the noise seed both zero, the key pair is KeyGen with zero seeds: one constant per level, recognisable by the 32 zero bytes at the start of the public key. Only the rejection seed `z` still comes from the DRBG.

We built the four reference Lore-SM3 trees with the Makefile flags (`-O3 -fomit-frame-pointer`, API_PKC DRNG) and made the first allocation of `kem_keygen`, the 33-byte tag buffer, fail. At every level two DRBG seeds gave the same public key and secret part. In 5 of 5 sessions a third party that ran its own faulted key generation from an unrelated seed decapsulated the key an unfaulted sender had encapsulated to the victim; with an unfaulted victim it never did. AVX Lore-128 and -512 builds behaved the same. A failed noise-PRF buffer makes the sampler abort instead, and a failed matrix-XOF buffer gives keys that are not public.

The allocation is Lore's own and fixed in size, and the attacker does not choose when it fails. The resulting key, however, is exposed for good, hence High. The heap copy is needless: every input has a compile-time bound, so a stack buffer of that size works.

Fix: Make `sm3_xof256` and the XOF squeeze return a status and propagate it to `kem_keygen`, or build the tagged input without the heap copy; never emit zeros in place of an error.

### Reproducing

```sh
sh kem-19/reproduce_sm3_alloc_failure.sh xof
```

The script checks the cited lines in the 12 SM3 trees, builds the four reference Lore-SM3 trees with the Makefile flags and `malloc` wrapped, and runs the third-party decapsulation with an unfaulted-victim control. It takes about 10 seconds.

## kem-19-9: Lore's `sm3_kdf` ignores the helper status, so a failed allocation leaves the session key unwritten or stale

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Lore-128, -256, -384 and -512 reference Lore-SM3 trees (run); the AVX and NEON SM3 trees only when built without their default `LORE_USE_AVX2_SM3`/`LORE_USE_NEON_SM3` option, whose `pseudoXOF` does not allocate
Discovery: Moderate
Exploitation: If one fixed-size allocation in the contest `pseudoXOF` fails, `kem_enc` returns 0 with the caller's unwritten key buffer, and `kem_dec` returns 0 with stale stack bytes as the rejection key or with a wrong key for an honest ciphertext; no use by an outsider is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #220](https://github.com/ngcc-dev/ngcc-harness/issues/220)

`sm3_kdf` is a `void` wrapper that casts away the status of the contest `pseudoXOF` (`sm3.c:9–15`). The helper returns before writing its output when one of its two fixed-size allocations fails (`auxfunc.c:500`, `:507`). `crypto_kem_enc_derand` writes the shared secret straight into the caller's buffer (`kem.c:137`; this and the `kem.c` lines below are one later at L2–L4). `crypto_kem_dec` derives the rejection key and the success key into uninitialised stack arrays (`:215`, `:229`) and returns 0 (`:242`). The checks in `KEM_AlgorithmInstance.c:102–106` and `:131–137` therefore never fire.

In the four reference trees (Makefile flags, `malloc` wrapped), a failure in the final encapsulation KDF returned 0 with the honest ciphertext and the caller's 0xA5 sentinel left in `ss`. A failure in the rejection KDF returned 0 with exactly the byte we had painted on the stack, and a failure in the success KDF returned 0 with a key that differs from the encapsulated one. In key generation the same failure inside `sm3_xof256` leaves the seed buffer unwritten; the resulting keys changed with the DRBG seed.

Every failing allocation is a fixed-size buffer in the contest helper, and each result serves only the caller's own buffer, stale stack data, or nobody, hence Low.

Fix: Make `sm3_kdf` and `sm3` return the helper status, check it at the three KDF calls and in `tagged_xof`, clear `ss` and return an error.

### Reproducing

```sh
sh kem-19/reproduce_sm3_alloc_failure.sh kdf
```

The script fails the allocation inside one chosen `pseudoXOF` call of `kem_enc` or `kem_dec` in the four reference trees and compares the results with unfaulted controls.

## kem-19-10: Theorem 4.3's ciphertext hybrid needs Cv, which shares the CRT-MLWR secret of Cu

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All Lore parameter sets (Lore-L1 to -L4); Theorem 4.3's Game G3 to G4 and G4 to G5 transitions
Discovery: Moderate
Exploitation: The IND-CPA bound does not follow from Definition 2.8 and MLWE as stated; no distinguisher or key recovery demonstrated
Credit: Make (Ke Ma)
Date: 2026-12-12
Original source: [Make's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4RWZOPBSIS36MSN5LHFQV676DD6NNWQN/), question 2

Algorithm 11 (physical p. 20) computes Cu = (A^T s′ mod q, A^T s′ mod t) and Cv = b′_q^T s′ + Encode(µ) + e″ from one secret s′; the reference encryption uses one `sp_crt` for both (`Lore-SM3/Lore-L1/indcpa.c:466` and `:493`). Theorem 4.3 (pp. 24–25) replaces Cu by uniform values in Game G4 "under the same CRT MLWR assumption applied to Cu", charging Adv^{CRT-MLWR}_{n,t,q,k,k,χ}(B3). Only then does it replace Cv in G5 by MLWE.

A reduction B3 that receives a Definition 2.8 sample (A^T, C′u) for an unknown s′ (p. 11) must still give the adversary the challenge's Cv, which depends on s′ through b′^T s′. It cannot compute Cv, and a Cv built from another secret has a different joint distribution with Cu; in a toy instance the statistical distance is 0.34. The usual argument treats [A^T; b′^T] as one (k+1)×k instance, but here the last row carries additive noise e″ and Cv compression rather than CRT rounding. That is an instance of neither Definition 2.8 nor standard MLWE, so the theorem rests on a joint assumption that the specification does not state, and §4.3's estimates are not shown to cover it.

This is a gap in the stated reduction, not evidence that Lore ciphertexts are distinguishable.

Fix: State the joint (k+1)-row assumption that the hybrid needs and argue its hardness at the submitted parameters, or replace Cu and Cv in one step under that assumption.

### Reproducing

```sh
python3 kem-19/reproduce_cpa_hybrid_gap.py
```

The certificate checks Theorem 4.3, Games G4 and G5, Definition 2.8 and Algorithm 11 in the frozen specification and the shared secret in the reference encryption, then enumerates a toy instance. It is not a Lore attack and runs in under a second.

## kem-19-11: `gen_matrix_ntt` reuses `q_poly` XOF bytes to sample `t_poly`, coupling the CRT components of every public matrix `A`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Lore-L1 to -L4, SM3 and SHAKE; reference, AVX and NEON implementations (all 24 trees by source; all 16 reference and AVX trees run, including the 4-way AVX2 SHAKE path)
Discovery: Moderate
Exploitation: None demonstrated against key recovery or IND-CPA; a linear-time distinguisher on `A = (q_poly, t_poly)` breaks Theorem 4.3's Game `G_1 -> G_2` PRG transition with advantage essentially 1 (losing 51 to 3,607 bits of matrix entropy across L1–L4, with more than half of joint `(q, t_lo, t_hi)` states impossible at L3–L4), leaving every key and ciphertext outside the uniform-`A` CRT-MLWR hypothesis of Definition 2.8
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #334](https://github.com/ngcc-dev/ngcc-harness/issues/334)

Definition 2.8 (physical p. 11) and Theorem 4.3 (pp. 24–25) require `expandA(seed_A)` to produce a public matrix `A` indistinguishable from uniform over `R_{tq}^{k×k} ≅ R_q^{k×k} × R_t^{k×k}`. In every submitted tree, `gen_matrix_ntt` (`polyvec.c:231,250–265` in the reference, SM3-AVX and SM3-NEON trees; `:223–245,266–302` in `NEON/Lore-SHAKE-NEON`, whose 2-way path always falls back to scalar) allocates a five-block XOF buffer `buf` (`5 × 168 = 840` bytes), squeezes five blocks `B_0…B_4`, and calls `rej_uniform_q`. Because `rej_uniform_q` consumes two bytes per accepted coefficient (`poly.c:724–740` in Ref-SM3), filling `LORE_N = 512` (L1–L3) or `768` (L4) coefficients requires at least 1,024 or 1,536 bytes (7 or 10 blocks), so 100% of matrix entries enter `while (ctr_q < LORE_N)`. Each iteration overwrites only the first 168 bytes (`buf[0..167]`), leaving `B_1…B_4` untouched in `buf[168..839]`. Immediately afterwards, `gen_matrix_ntt` passes `buf` (840 bytes) straight to `rej_uniform_t` without squeezing fresh output. The 4-way AVX2 path in `AVX/Lore-SHAKE-AVX` (`polyvec.c:380–442`) explicitly mirrors this wrap-around so that AVX2 matches the reference KATs.

Because `rej_uniform_t` accepts every byte for `t ∈ {2, 4}`, it consumes `buf[0..LORE_N-1]`: 16 bytes of `B_6` plus 344 stale bytes of `B_1…B_3` (`360/512 = 70.3%`, 180 coupled pairs per polynomial) at L1–L3, and 24 bytes of `B_9` plus 600 stale bytes of `B_1…B_4` (`624/768 = 81.3%`, 312 coupled pairs) at L4, in the ~99% of polynomials with no `0xFFFF` rejection. For each reused two-byte word `(b_lo, b_hi)`, `barrett_reduce((int16_t)(b_lo | (b_hi << 8)))` reduces to `(b_lo - b_hi) mod 257` for `b_hi < 128` and `(b_lo - b_hi - 1) mod 257` for `b_hi >= 128`, while `rej_uniform_t` emits `(b_lo mod t, b_hi mod t)`. Writing `delta = ((t_lo - t_hi) - q_mod257) mod t`:
- at `t = 2` (L1, L2), `delta = 0` holds for `49,279 / 65,535` (75.20%) of coupled words instead of 50%, and deterministically for `q ∈ {127, 128, 129}` (`TVD = 0.252`, `0.284` bits mutual information per word: 51.2 and 204.8 bits lost per matrix);
- at `t = 4` (L3, L4), `delta = 0` holds for 75.20% and `delta = 2` is strictly impossible (`0 / 65,535`), leaving 2,080 of 4,112 `(q, t_lo, t_hi)` states with probability zero (`TVD = 0.564`, `1.285` bits mutual information per word: 2,081.2 and 3,607.4 bits lost per matrix).

Across all 16 reference and AVX trees (100 seeds each, with `LORE_USE_AVX2_SHAKE` enabled for AVX-SHAKE), `gen_matrix_ntt` matched a fresh-XOF `t_poly` control in 0 of 100 matrices and the stale-buffer model in 100 of 100, with Reference and AVX matching bit for bit. At L3–L4, `delta = 2` occurred 0 times across 876,036 coupled pairs (against ~25.0% in fresh-XOF controls), `q ∈ {127, 128, 129}` had `delta = 0` in 100% of occurrences across all 16 trees, and a public distinguisher `B_1` seeing only `(q_poly, t_poly)` flagged 100 of 100 candidate matrices and 0 of 100 fresh-XOF controls on every tree.

Because `A` is public and the coupling links NTT-domain `A mod q` to coefficient-domain `A mod t` non-linearly, we know of no concrete lattice attack that exploits it. The submitted `expandA` nevertheless fails Theorem 4.3's Game `G_1 -> G_2` PRG hypothesis completely and leaves every matrix outside Definition 2.8's uniform-`A` CRT-MLWR assumption, hence Medium.

Fix: Squeeze fresh XOF output (or use a separate domain-separated XOF stream) for `t_poly` in both scalar and SIMD paths of all 24 trees, size `NBLOCKS` for `LORE_N = 512 / 768`, and regenerate the KATs.

### Reproducing

```sh
sh kem-19/reproduce_gen_matrix_reuse.sh
```

The witness checks all 24 trees in source, builds and runs all 16 reference and AVX trees (100 seeds each) against fresh-XOF and stale-reuse models, verifies Reference/AVX bit-identity, measures the `(q_poly, t_poly)` correlation and single-matrix distinguisher `B_1`, and computes exact per-word and per-matrix mutual information. It takes about 10 seconds.

## kem-19-12: `rej_uniform_q` casts `uint16_t` to `int16_t` before `barrett_reduce`, emitting `-1` and biasing matrix `A` modulo 257

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 24 submitted Lore trees (Reference_Implementation, Optimized_Implementation/AVX, and Optimized_Implementation/NEON across Lore-SHAKE and Lore-SM3, Levels 1–4)
Discovery: Trivial
Exploitation: Public matrix A shifts all 32,767 accepted inputs in [32768, 65534] down by 1 mod 257, emitting raw -1 on 127 inputs and skewing mod-257 counts to hist[128]=256 and hist[256]=254 (TVD 1.526e-5 per coefficient, < 6e-4 bits entropy loss per matrix); downstream scalar and AVX2 NTT/packing handle -1 without error and Reference/AVX2 remain bit-identical, so the impact is minor specification divergence baked into the submitted KATs
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #350](https://github.com/ngcc-dev/ngcc-harness/issues/350)

§3.5 (physical p. 22) specifies that `expandA` interprets its XOF output as uniform integers in `[0, tq - 1]`, and §4.2 Theorem 4.3 (pp. 24–25) replaces `expandA` output with uniform elements in Game `G_1 -> G_2`. In all 24 submitted trees, `rej_uniform_q` (Reference `poly.c:723–725`, AVX `:743–763`, NEON `:741–742`) reads a 16-bit unsigned word `val`, rejects only `val == 0xFFFF` (accepting `65,535 = 255 × 257` inputs), and calls `barrett_reduce((int16_t)val)` (`reduce.h:20–25`, which computes two folds `t = (t & 0xFF) - (t >> 8)`). For `val ∈ [0, 32767]`, `(int16_t)val = val`, reducing to `val mod 257 ∈ [0, 256]`. For all `32,767` accepted inputs in `[32768, 65534]`, however, the signed cast yields `val - 65536 ≡ val - 1 (mod 257)` because `65536 = 255 × 257 + 1`.

Exhaustively feeding all `65,536` 16-bit inputs `[0, 65535]` into `rej_uniform_q` across Reference and AVX trees confirms `65,535` accepted (`0xFFFF` rejected) with raw outputs in `[-1, 256]`: `raw[-1] = 127`, `raw[256] = 127`, `raw[128] = 256`, and `255` for every other value in `[0, 255]`. Reduced modulo `257`, the histogram is `hist[128] = 256`, `hist[256] = 254`, and `255` for all other residues (versus exact `255` everywhere and zero `-1` outputs for unsigned `val % 257`). Per coefficient, this gives `TVD = 1/65535 ≈ 1.526e-5`, entropy loss `8.633e-8` bits, `R_inf = 256/255 ≈ 1.003922`, and `R_2 = 1 + 2/(255²·257) ≈ 1.000000120`. Across a full `k × k` matrix (`m = 512, 2048, 4608, 6912` coefficients at L1–L4), the entropy loss is `4.42e-5`, `1.77e-4`, `3.98e-4`, and `5.97e-4` bits (`< 6e-4` bits), `R_2^m` is `1.000061`, `1.000245`, `1.000552`, and `1.000828`, and `R_inf^m` is `7.42`, `3.03e3`, `6.80e7`, and `5.61e11`.

Downstream scalar and AVX2 (`-DLORE_USE_AVX2_POLYMUL_NTT`) NTT multiplication (`poly_pointwise_montgomery` + `poly_invntt_tomont`) and `lore_poly_pack_q_split` produce zero difference when `-1` entries are replaced with canonical `256`. Reference and AVX2 builds remain bit-identical on keygen/encaps/decaps, whereas replacing `barrett_reduce((int16_t)val)` with unsigned `val % 257` changes public keys and KATs immediately because roughly half of `A`'s `q`-coefficients shift by `1 mod 257`. This bug has a distinct root cause from `kem-19-11`: `kem-19-11` couples `q_poly` and `t_poly` through XOF buffer reuse in `gen_matrix_ntt`, whereas `kem-19-12` biases `q_poly`'s marginal distribution inside `rej_uniform_q` alone. Because the statistical bias is negligible and `-1` causes no downstream miscomputation, the impact is minor specification divergence baked into the submitted KATs, hence Low.

Fix: Reduce `val` modulo `257` as an unsigned integer in `rej_uniform_q` across all 24 trees (producing uniform outputs in `[0, 256]`) and regenerate the KATs.

### Reproducing

```sh
sh kem-19/reproduce_rej_uniform_q_cast.sh
```

The witness checks `rej_uniform_q` and `barrett_reduce` across all 24 trees, builds and runs exhaustive `[0..65535]` tests on Reference and AVX trees against an unsigned-modulo control, verifies zero difference between `-1` and `256` across scalar and AVX2 NTT plus packing, checks Reference/AVX2 bit-identity versus KAT divergence under unsigned modulo, and computes exact TVD, entropy loss, `R_inf` and `R_2` across L1–L4. It needs `gcc`, `python3` and AVX2, and takes about 3 seconds.

## kem-19-13: One-sided `{0, +1}` rounding at `t = 2` invalidates Lore's correctness analysis; a concrete Lore-256 counterexample is confirmed, while joint DFR and FO impact remain unproved

Severity: High
Status: Proof gap
Layer: Design
Affected: Lore specification §2.6, §3.2 Algorithm 3, §4.1 Theorems 4.1–4.2 and Tables 2–3, and the shared rounding/sampling source in all 24 submitted trees; the concrete runtime counterexample is limited to unmodified Reference `Lore-SHAKE-L2` and `Lore-SM3-L2`. Lore-128 runtime failures, joint DFRs, and KEM FO impact are not confirmed
Discovery: Moderate
Exploitation: For a fixed valid Lore-256 key, one failing uniformly sampled 256-bit message gives fixed-implementation per-key failure probability at least `2^-256 > 2^-259.28`, contradicting Theorem 4.2's completeness claim for that key. The registered witness finds such key/message pairs by screening, but does not estimate a per-key or joint DFR. No Lore-128 runtime failure, public failure-finding or chosen-ciphertext attack, key recovery, or Theorem 4.4 IND-CCA consequence is established; the numerical DFR models are leads only
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #539](https://github.com/ngcc-dev/ngcc-harness/issues/539)

The specification defines `Sym(t) = {-floor((t-1)/2), ..., ceil((t-1)/2)}` (`kem-19-spec.md:221–227`), so `Sym(2) = {0,1}` and `Sym(4) = {-1,0,1,2}`. In the submitted `sym_mod`/`find_closest_r_idx` path (`poly.h:10–23`, `poly.c:457–469`), `t = 2` has `r_val = 0` and maps residues `0 -> 0`, `1 -> +1`, producing the one-sided law `{0: 1/2, +1: 1/2}` with mean `+1/2`. The `t = 4` L3/L4 path instead realizes the zero-mean law `{-1: 1/4, 0: 1/2, +1: 1/4}`. Thus the symmetric-law forensic comparison is relevant to the specification's analysis, but only the L1 repetition-tail value is computed by the registered witness; the other forensic numbers previously quoted here are not certified by that script.

Because `sampler.c` draws the secret polynomials from a merged zero-sum pool, the one-sided mean induces the coherent prefix-sum shift

$$\Delta_i(\mathbf{s},\mathbf{s}') = \sum_{l=0}^{k-1}\bigl(S_i(s'^{(l)})-S_i(s^{(l)})\bigr).$$

Regression on unmodified Reference C gives slope approximately `+1.00` at L1/L2 and approximately `0.00` at the L3 `t = 4` control. This confirms the source-level mechanism, not a joint failure probability.

**Confirmed Lore-256 correctness counterexample.** Algorithm 17 samples `m <- {0,1}^lambda` (`kem-19-spec.md:588–595`). In Reference L2, `crypto_kem_enc` fills 32 message bytes with `randombytes` and calls `crypto_kem_enc_derand` (`kem.c:161–165`); the deterministic function hashes that message and derives the remaining coins before `indcpa_enc` (`kem.c:116–126`). Consequently, for any fixed valid key, one failing 256-bit message has probability mass at least `2^-256` under honest encapsulation. The registered witness produces an actual `ss_enc != ss_dec` mismatch for such a fixed valid L2 key and message in both SHAKE and SM3 Reference builds. Since `2^-256 > 2^-259.28`, this single counterexample refutes Theorem 4.2's stated `2^-259.28` completeness bound for that key; no sampled-rate estimate is needed.

**Evidence limits and non-promoted models.** The witness first selects an extreme key using secret keygen material and then executes encapsulation only when a separate tail score passes `sc >= 11.5` (`reproduce_t2_onesided_dfr.sh:493–538`). Its `tested_enc` denominator is therefore a screened subset, not the candidate-seed budget. The earlier `7 / 10^6` and `31 / 10^6` per-key rates and all claims based on them are withdrawn. The L2 numerical model uses 24 random strata, restricted midpoint differences, and no Monte-Carlo error bound; the L1 model holds `Delta` constant within four-coordinate blocks and does not implement the previously claimed 405 intra-block patterns or covariance correction. Conditional coordinate independence also does not capture shared-public-`A` and rounding-noise correlations. The printed `2^-64.x` and `2^-33.x` values are accordingly exploratory model outputs, not exact or confirmed joint DFRs.

For L1, the active CRT decoder is `poly.c:486–537`, not `:663–696`. With four repetitions, `dist_to_0 + dist_to_1 = 1028`: an `m = 0` bit fails when `dist_to_0 >= 515`, while an `m = 1` bit fails when `dist_to_1 >= 514`. Averaging those two thresholds leaves the script's exploratory 50/50 calculation unchanged, but the earlier message-specific labels were reversed.

Finally, Theorem 4.3 is the PKE IND-CPA statement. The KEM FO statement is Theorem 4.4 (`kem-19-spec.md:715–730`), whose failure term is `Adv^DFR_Lore.PKE(B2)` for an adversary finding a decryption-failing ciphertext. The witness supplies neither that `B2` construction nor a chosen-ciphertext advantage, so the former `q_D delta` / `sqrt(delta)` substitution and categorical `2^80`-query FO conclusion are removed. `High / Proof gap / Design` records the serious correctness-analysis failure while keeping the confirmed L2 counterexample distinct from the unproved L1, joint-DFR, and FO consequences; no Critical primary break is claimed.

Fix: Use an unbiased zero-mean tie rule or widen the affected parameters to the `t = 4` construction, regenerate KATs, and re-derive completeness using the active decoders and joint coefficient correlations. Construct and cost the Theorem 4.4 `B2` failure-finding adversary before making an IND-CCA claim.

### Reproducing

```sh
sh kem-19/reproduce_t2_onesided_dfr.sh
NGCC_LONG=1 sh kem-19/reproduce_t2_onesided_dfr.sh
```

The witness audits the shared source across all 24 trees, checks the L1/L2 versus L3 regression, and finds screened, fixed-valid-key L2 counterexamples in unmodified Reference SHAKE and SM3 builds, printing the first counterexample's test seeds. `NGCC_LONG=1` increases the screening budget; it does not turn that screening into a rate measurement. The script also prints explicitly labeled exploratory conditional-independence models. It does not certify joint DFRs, Lore-128 failures, public failure-finding cost, or Theorem 4.4 impact.
