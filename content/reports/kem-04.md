<!-- synchronized report: kem-04/report.md -->
Candidate: BAG-Piglet
Family: Code-based (rank metric)
Archive: [BAG-Piglet.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BAG-Piglet.zip) (SHA-256: `31afe1f2f4e97ad77929d7855c7d9011d69755049d155c09be9339bc99b1d405`)

## kem-04-1: Secret-dependent pivoting in the Gabidulin decoder

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference implementations, all four parameter sets
Discovery: Moderate
Exploitation: Local control-flow/cache observer; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The decapsulator expands the private PKE key and decrypts a chosen ciphertext. The resulting word combines ciphertext with private `x` (`src/scheme/bag_piglet.c:325-378`). The augmented-Gabidulin decoder calls `gabidulin_code_decode_3`; its discrepancy-dependent loop chooses a pivot index and branches on discrepancy values (`src/common/gabidulin.c:273-390`). The branchless final KEM fallback selection does not hide that earlier secret-dependent control flow and memory access. No inversion from observed pivots to private `x` has been shown, so this is not rated a full key-recovery or remote attack.

Constant-time fix (moderate, hence Medium): the pivot search loop, data-dependent swaps and update branches must be replaced by a fixed-iteration decoder with masked pivot selection and swaps. That technique is published (Bettaieb, Bidoux, Gaborit and Marcatel, PQCrypto 2019) and has moderate cost, so this is a substantial rewrite without a significant performance loss.

### Reproducing

The source-level witness is the chain `src/common/ccakem.c:125-132` → `src/scheme/bag_piglet.c:325-378` → `src/common/augabidulin.c:120-133` → `src/common/gabidulin.c:273-390` under `Implementations/Reference_Implementation/bag_piglet128/`. See `constant_time.md` for the secret/public classification and scope.

## kem-04-2: The rejection key does not bind the received ciphertext

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All BAG-Piglet parameter sets; key recovery executed for BAG-Piglet-128 and -256
Discovery: Non-trivial
Exploitation: Recovery of the decryption secret `x` and of honest challenge keys from 57,057 (BAG-Piglet-128) and 353,557–392,779 (BAG-Piglet-256, two runs) decapsulation queries; about 2^19 and 2^26 queries estimated for -384 and -512, not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

Algorithm 2 (§1.4) specifies `K(ξ, ct')` on rejection, where `ct'` is the re-encryption of the decrypted message rather than the received ciphertext; `ccakem_decaps` follows it. Distinct invalid ciphertexts that decrypt to the same message therefore share a rejection key, exposing a plaintext-checking oracle when keys are observable. This departs from standard Fujisaki–Okamoto rejection, so the stated IND-CCA2 proof does not establish the submitted construction's claim.

The oracle recovers the decryption secret `x`. The attacker records the rejection key of one ciphertext that decrypts to a fixed nonzero `m0`; a later decapsulation returns that key exactly when its ciphertext also decrypts to `m0`. Probe ciphertexts with `u = (u1, 0)` place a chosen subspace in the suffix that the augmented-Gabidulin decoder annihilates (`augabidulin.c:70–133`) and a known number of extra error dimensions in the prefix, so decoding succeeds exactly when that subspace meets the support of `x·u1` plus a known offset. Taking `u1 = 1` tests `Supp(x)`; taking `u1 = h1` with offset `s1` tests `Supp(y1)`. With both supports known, `s1 = x·h1 + y1` is an overdetermined linear system over F2 whose unique solution is `x`, which decrypts any honest ciphertext to its key `K*`.

Reclassified from High to Critical on 2026-10-31 after recovery of `x` and the challenge key. The separate implicit-rejection seed is not recovered. At BAG-Piglet-384 and -512 the reference decoder accepts errors beyond its textbook radius, so the probes were not calibrated there; the query counts for those sets are estimates.

### Reproducing

```sh
python3 kem-04/reproduce_rejection_key.py kem-04/lib/libbag_piglet_128.so
sh kem-04/reproduce_key_recovery.sh     # NGCC_LONG=1 adds BAG-Piglet-256
```

The second script builds `kem-04/reproduce_key_recovery.c` against the unmodified reference sources. The attack uses only the public key and `ccakem_decaps` outputs; the secret key is read only by the final validation line. BAG-Piglet-128 takes about five minutes; BAG-Piglet-256 takes about an hour.

## kem-04-3: Removing one error block puts maximal-minors key recovery below the BAG-Piglet-128 target

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BAG-Piglet-128 parameters; BAG-Piglet-256 is within about 2 bits of its target by an unvalidated estimate and is not claimed
Discovery: Non-trivial
Exploitation: Estimated classical key-recovery cost of 2^118.4, or 2^114.6 with the reported refinement, against a 128-bit target; no attack executed
Credit: Tianrui Wang, Anyu Wang, Yuxuan Li, Qicheng Teng and Bo Pang; cost replay by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [Wang et al., *Decoding Cost Lens: Cost Estimation for Code-Based Cryptography*, ePrint 2026/2994](https://eprint.iacr.org/2026/2994), §4.4 and Tables 6–7
Follow-up source: [the authors' 2026-11-24 PKC Forum announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MJW5ZUNQTBEOZZALFR7ADNALFE23OUYP/); [the BRQC, BRA and C-Multi-UR-AG teams' 2026-11-25 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/)

The public key is `s = x·h + y` with `h = (h1, h2)`, so the secret `(x, y1, y2)` is three blocks of length `n` and rank 4 under two equations (Equation (1), physical p. 10). Proposition 3.1 (physical p. 19) prices the maximal-minors (MM) attack on this instance with ω = 2.8 (physical p. 16), and Table 5 (physical p. 21) declares 2^148 for BAG-Piglet-128.

The proposition lets the attacker guess coordinates to be zero but not puncture them, and puncturing costs nothing. Guess one coordinate of the first block and five of the third to be zero, with probability 2^-24, and puncture the other 38 coordinates of the third block. The third block is then gone. The remaining two-block system has about 2^33.7 minor variables in place of 2^50.7 and is still overdetermined. Ordinary MM costs 2^118.4 at ω = 2.8 and 2^125.2 at ω = 3.

Wang et al. also give a zero-direction variant (ZD-MM), which leaves the last zero unguessed and tests every direction in one block against a kernel that is computed once. It costs 2^114.6 here.

For BAG-Piglet-256 ordinary MM costs 2^261.8, above target. The paper's ZD-MM estimate packs pairs of coordinates over `F_4`, which gives three blocks of length 39 and rank 6 with extension degree 79 (Table 1: `n = 78`, `m = 79`, key weights 6). Six guessed zeros in the first block and contraction of the second give 2^254.0 at the specification's ω = 2.8 (Table 5 declares 2^269); the estimate reaches 2^256 at ω = 2.833. It rests on ZD-MM alone, whose rank assumptions have not been checked on any instance, so BAG-Piglet-256 is not claimed. BAG-Piglet-384 and -512 stay above their targets (2^394.2 and 2^567.6).

The authors' [2026-11-24 PKC Forum announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MJW5ZUNQTBEOZZALFR7ADNALFE23OUYP/) lists BAG-Piglet-256 with BAG-Piglet-128 as below target by ZD-MM, and links the estimator's source code at `github.com/ISYRHH/CodeBasedEstimator`, which was not evaluated. BAG-Piglet-256 was listed in this entry from 2026-11-24 on that basis and withdrawn on 2026-11-25. In a [2026-11-25 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/), the BRQC, BRA and C-Multi-UR-AG teams dispute the ZD-MM model. They say its equation counts do not show that the matrices have the ranks it needs, and that it has not been run on an instance. They also say that the paper's count of independent equations depends on the order of the blocks and is too large. The counts in this entry are the minimum over all block orders, which is the bound the reply describes. At BAG-Piglet-256 the order matters: the paper's listed order gives 2^63.44 equations for 2^63.35 unknowns, and the minimum, 2^63.27, is the one that reproduces 2^254.0. The BAG-Piglet-128 claim does not use ZD-MM. Its system has 2^33.78 equations for 2^33.69 unknowns in either block order, so it is overdetermined, the case the reply accepts.

These are cost estimates in the specification's own model: operation counts without constants, and MM equations assumed independent. No decoding was run.

### Reproducing

```sh
python3 security/rank_mm_costs.py --report-id kem-04-3
```

The witness finds the block-removing guess by its own search and recomputes the paper's ordinary-MM and ZD-MM key-recovery exponents for all four sets to three decimals. The ZD-MM figures are recomputed as the paper models them; that does not validate the model.

## kem-04-4: The coded BAG-Piglet-128 parameters have a 2^-82.2 failure rate, not the claimed 2^-130

Severity: High
Status: Proof gap
Layer: Design
Affected: BAG-Piglet-128 as defined by Table 2 and the submitted reference and optimized implementations; BAG-Piglet-256, -384 and -512 are not affected
Discovery: Moderate
Exploitation: None demonstrated; about 0.2 decryption failures are expected among 2^80 honest ciphertexts, and no failure-based key recovery is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23

The specification gives BAG-Piglet-128 two shapes. Table 1 (physical p. 8) lists `n = 47` and `m = 43`. Table 2 on the same page defines the ring by `P(X)` of degree 43 and the field by `f(X)` of degree 47, and `src/scheme/parameters.h:13–18` in both trees has `n = 43`, `m = 47`, `n′ = 43`, `n1 = 2` and `ε = 30`. The sizes are the same either way. The failure rate of physical p. 4 depends on `n` through the length `n·n1 − n′` of the augmented tail. With `δ = 35`, Table 1's `n = 47` gives 2^-130.2, the 2^-130 of Table 5 (physical p. 21). The coded `n = 43` gives 2^-82.2. The other three levels are stated consistently and reproduce Table 5.

The IND-CCA argument (physical p. 14) assumes a failure probability bounded by 2^-λ. At the coded rate, 2^80 decapsulations of honest ciphertexts contain about 0.2 failures, so the Fujisaki–Okamoto bound loses its meaning near the evaluation budget of 2^80 queries. At 2^64 the expected number is 2^-18. No attack that uses failures has been shown. A failure depends on the secret key, but finding one costs about 2^82 decapsulations.

### Reproducing

```sh
python3 kem-04/reproduce_failure_rate.py
```

The script reads the parameters of all four levels from `parameters.h` in both trees and evaluates the specification's failure-rate formula. For BAG-Piglet-128 it also evaluates Table 1's `n = 47` and prints the expected failures at 2^64 and 2^80 ciphertexts. It runs in under a second.

## kem-04-5: Decapsulation ignores the ciphertext length and reads past a short buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations
Discovery: Trivial
Exploitation: A ciphertext declared one byte short, or as one byte, makes decapsulation read past it and fault at a guard page in all four reference sets; no disclosure or key recovery shown
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-04_BAG-Piglet)

`kem_dec` casts `sk_len_bytes` and `ct_len_bytes` to void and calls `ccakem_decaps(ss, sk, ct)` (`src/kat/KEM_AlgorithmInstance.c:54–63`). `kem_enc` discards `pk_len_bytes` in the same way (`:43–52`). The file is identical in all eight trees.

`ccakem_decaps` has no length parameter. It passes `ct` to `bag_piglet_pke_decrypt`, whose parser unpacks `2·m·n·n1` bits with `ffi_vec_from_string_compact` (`src/common/parsing.c:74–78`, `src/ffi/ffi_vec.c:458–469`). It takes the 16-byte salt at `ct + CPAPKE_CT_SIZE` (`src/common/ccakem.c:127`) and compares `CPAPKE_CT_SIZE` bytes of `ct` with the re-encryption (`:136–137`). In total it reads `CCAKEM_CT_SIZE` bytes, 1027 for BAG-Piglet-128.

A caller that holds a shorter ciphertext in a buffer of its declared size therefore causes a read beyond that buffer. The same holds for a short public key in `kem_enc` and a short secret key in `kem_dec`.

In each of the four reference sets, built from the unmodified sources, an honest ciphertext whose bytes end at an inaccessible page decapsulates to the right key. Declared one byte short or as a single byte, the same placement terminates the process with a segmentation fault. The reporters describe the one-byte case under AddressSanitizer. The over-read bytes enter the decoder and the key derivation, and nothing shows that they can be recovered from the returned key. Callers that pass full-length inputs are unaffected.

### Reproducing

```sh
sh kem-04/reproduce_short_ciphertext.sh
```

The script checks the discarded length in all eight wrappers, then builds the four reference sets with `kem-04/reproduce_short_ciphertext.c` and decapsulates a full-length, a one-byte-short and a one-byte ciphertext placed before a `PROT_NONE` page. It runs in about 20 seconds.

## kem-04-6: The implemented key derivation is not the one Algorithm 2 specifies

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations
Discovery: Trivial
Exploitation: An implementation written from the specification derives different ciphertexts and keys; no cryptographic attack shown
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/key-encapsulation/kem-04_BAG-Piglet)

Algorithm 2 (physical p. 7) derives `(k, θ) ← G(ID(pk), m, salt)` and the session key `K(k, ct)`. `G` and `K` map to 512 bits and are instantiated by SHA3-512 and SHAKE256 (physical pp. 5 and 7). `ID(·)` is called a public-key entropy extraction function and is not defined. The rejection value `ξ` is 512 random bits kept in the secret key.

The submitted code computes all of these with one function, `sm3_xof_domain`, which appends a domain byte to its input and calls the contest's `pseudoXOF` (`src/common/ccakem.c:11–32`). `ID(pk)` is `λ/8` bytes of the XOF of `pk‖0x02` (`:52–55`). `G` hashes `ID‖m‖salt‖0x03` to `2λ/8` bytes (`:56–60`). `K` hashes `k‖ct‖0x04` to `λ/8` bytes (`:63–72`). `ξ` is `λ/8` bytes derived from the secret seed with domain byte `0x01` (`:34–45`). The sizes are in `src/scheme/parameters.h:36–41`. The file is identical in all eight trees.

The use of `pseudoXOF` in place of SHA-3 is the contest's placeholder substitution and is not counted here. The remaining differences do not depend on the hash. The domain bytes and the definition of `ID` appear nowhere in the specification. The code's `G` returns `2λ` bits and its `K` and `ξ` have `λ` bits, where the specification states 512 bits for each. At BAG-Piglet-512 the code takes 1024 bits from `G`; a 512-bit `G` cannot supply both `k` and the 64-byte `θ`.

An implementation written from the specification, with any hash, therefore cannot reproduce the submitted ciphertexts, keys or test vectors. The code is consistent with itself, and no security consequence is shown.

### Reproducing

```sh
pdftotext -f 5 -l 7 -layout kem-04/kem-04-spec.pdf - | grep -E 'SHA3-512|ID\(·\)'
sed -n '11,72p' kem-04/Implementations/Reference_Implementation/bag_piglet128/src/common/ccakem.c
```

This is a source witness.

## kem-04-7: A failed XOF allocation samples the secret key or the encryption coins from the public seed

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512, reference and optimized implementations (identical files)
Discovery: Moderate
Exploitation: If one fixed-size helper allocation fails, key generation publishes a key whose decryption key anyone recomputes from it, or encapsulation returns a session key anyone computes from the public key and ciphertext; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; session-key recovery from the ciphertext by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #110](https://github.com/ngcc-dev/ngcc-harness/issues/110)

Both `sm3_xof` wrappers discard the status of the contest's `pseudoXOF` (`src/scheme/bag_piglet.c:16–19`, `src/common/ccakem.c:16–19`). The helper returns without writing its output when one of its fixed-size allocations fails (`auxfunc.c:486–497`). BAG-Piglet's own allocations abort on failure (`bag_piglet.c:50–54, 167–170`), and `kem_keygen`, `kem_enc` and `kem_dec` return 0 (`src/kat/KEM_AlgorithmInstance.c:40, 51, 62`). (An exception in `src/rbc/rbc_vec.c:49–54`, where `rbc_vec_get_rank` returns `0` on `calloc` failure instead of aborting, is recorded in `kem-04-13`.)

Algorithm 1 (physical p. 6) derives `h` from `shake256(ρ)`, the secret `(x, y)` from `shake256(σ)` and the coins from `shake256(θ)`. The code expands `pk_seed` (ρ) into the heap buffer `output` and then overwrites it with the secret expansion: `sk_seed` in key generation (`bag_piglet.c:62, 77`) and the coin in encryption (`:171, 193`). If the second expansion fails, `output` keeps `XOF(ρ)`, and ρ is the first field of `pk`:

- Key generation returns 0 with a public key whose PKE secret anyone gets by running the key generation with ρ for both seeds. In all eight trees that key decrypted fresh encapsulations and, with the KEM key derivation (`ccakem.c:47–72`), gave each sender's session key. The owner's `kem_dec` re-derives the true secret (`ccakem.c:129–130`) and disagrees with every sender.
- Encapsulation returns 0 with coins `XOF(ρ)`. `Enc(pk, m; ρ)` is affine in the bits of `m`, so `m` and then the session key follow from `pk` and `ct` by linear algebra over GF(2), in all eight trees. The recipient rejects.
- A failed session-key KDF (`ccakem.c:112, 142`) returns the caller's unwritten buffer.

Every failing allocation is a fixed-size buffer in the contest helper, hence Medium.

Fix: Check the status in both wrappers, as the code already does for its own allocations, and use separate buffers for the public and secret expansions.

### Reproducing

```sh
sh kem-04/reproduce_xof_alloc_failure.sh
```

The witness checks the cited lines, builds the eight trees with the CMake flags, fails the first allocation of the chosen `pseudoXOF` call, and recovers the keys from `pk` and `ct` only. Unfaulted controls must not match. It takes about 60 seconds.

## kem-04-8: A ciphertext computed from the public key makes decapsulation loop forever

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations (identical files)
Discovery: Moderate
Exploitation: Anyone holding the public key can send a ciphertext that keeps the decapsulating thread busy indefinitely; no disclosure or key recovery
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #295](https://github.com/ngcc-dev/ngcc-harness/issues/295)

`ffi_elt_nth_root(o, e, n)` should return e^(2^−n). It sets `exp = n(m − 1) mod m` and squares once before its loop (`src/ffi/ffi_elt.c:59–66`), so for n = 0 it returns e² instead of e. `q_polynomial_left_div` passes the divisor's q-degree as n and loops while the remainder's degree is at least the divisor's (`src/common/q_polynomial.c:464–479`). With a divisor of q-degree 0, each step replaces the ratio y of the leading coefficients by y + y², which is zero only when y = 1. Because m is odd (47, 79, 103, 131), Tr(1) = 1 while Tr(y + y²) = 0. After the first step y can never equal 1, so the loop does not end.

Decryption adds x·u to v (`src/scheme/bag_piglet.c:361–362`), so with u = 0 the decoder sees v alone, and g is expanded from the public seed (`:355–358`). Let A be the q-polynomial of q-degree k′ = k + ε that vanishes on g_0, …, g_{k′−1}. Set the error part and the first k′ positions of v to zero, and position i ≥ k′ to (c·A(g_i))^(2^(m−ε)). The interpolation in `gabidulin_code_decode_3` then ends with V1 of q-degree 0, and the first left division (`src/common/gabidulin.c:425`) never returns. The re-encryption check is never reached.

In all eight trees, built from the unmodified sources, honest ciphertexts decapsulated correctly. The crafted ciphertext was still in that division, with a divisor of q-degree 0, after 20 seconds. A copy of `ffi_elt.c` that returns e for n = 0 made it return. Each such ciphertext ties up one thread; nothing is corrupted or disclosed.

Fix: Return e when `exp` is 0, and stop the division with an error when the remainder's degree does not fall.

### Reproducing

```sh
sh kem-04/reproduce_nth_root_hang.sh
```

The script checks both functions in all eight trees. It builds each tree with `kem-04/reproduce_nth_root_hang.c`; the optimized trees use the CMake `-O3 -mpclmul`. It decapsulates an honest and a crafted ciphertext in child processes with a 3-second limit (`LIMIT=` changes it) and records the divisor degree of the running division. A patched `ffi_elt.c` in the temporary directory is the control. It takes about 35 seconds.

## kem-04-9: message_random2 indexes its tail mask by PARAM_K, clearing five bits of every encapsulated plaintext

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations (byte-identical `src/ffi/ffi_vec.c` and `src/common/ccakem.c` in all eight trees)
Discovery: Trivial
Exploitation: Five bits of the first plaintext coordinate are fixed to zero in every encapsulation, shrinking the plaintext space from 141, 316, 412 and 524 bits to 136, 311, 407 and 519 bits; all four remain above their classical security targets and no attack follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #319](https://github.com/ngcc-dev/ngcc-harness/issues/319)

Algorithm 2 (physical p. 7) samples the encapsulated plaintext `m` uniformly from `F_{2^m}^k`. `ccakem_encaps` calls `message_random2(message, PARAM_K)` (`src/common/ccakem.c:107`), where `PARAM_K` is the vector dimension (3 for BAG-Piglet-128; 4 for -256, -384 and -512), whereas the packed buffer has `CPAPKE_PT_SIZE = (PARAM_M * PARAM_K + 7) / 8` bytes (18, 40, 52 and 66 bytes; `src/scheme/parameters.h:13–14,28,48`). `message_random2` packs the random vector via `ffi_vec_to_string_compact`, which already clears the buffer with `memset` and writes exactly `PARAM_K * PARAM_M` bits (`src/ffi/ffi_vec.c:271–278,444–456`), and then executes `o[size - 1] &= 0x07` (`:276`).

Using the coordinate count `size = PARAM_K` as a byte index unconditionally clears bits 3–7 of `message[2]` at BAG-Piglet-128 (bits 19–23 of `m_0`) and of `message[3]` at -256, -384 and -512 (bits 27–31 of `m_0`). Even on the final byte, `0x07` would mismatch the actual `5` (128) or `4` (256/384/512) used tail bits.

The effective plaintext space shrinks by 5 bits, from `2^141`, `2^316`, `2^412` and `2^524` to `2^136`, `2^311`, `2^407` and `2^519` (note that BAG-Piglet-128's coded `PARAM_M = 47` matches Table 2 rather than Table 1's swapped `m = 43`). All four stay 7 to 55 bits above their classical targets (128, 256, 384 and 512 bits) and meet §2.2's `2^{km} >= 2^lambda` rule (physical p. 10); the three higher levels also stay above their quantum targets, while at 128 bits the raw square root (70.5 → 68.0) omits the full PKE-encryption Grover oracle cost. Every masked plaintext remains a valid `F_{2^m}^k` element and decapsulates normally; the underlying rank-decoding problems and Theorem 3.1 are unaffected, and SFO Lemmas 3.1–3.2 (pp. 14–15) lose 5 bits in `|M|`.

In all eight unmodified trees (reference `-O2` and optimized `-O3 -mpclmul`), 256 direct calls to `message_random2` and 16 end-to-end `kem_enc`/`kem_dec`/PKE-decrypt runs never set any of the five bits `(msg[PARAM_K - 1] & 0xF8)`, observing exactly 136/141, 311/316, 407/412 and 519/524 active bits while neighboring bytes were nonzero in 243–252 of 256 direct trials and 16 of 16 KEM trials. Removing `o[size - 1] &= 0x07` in temporary copies restored all 141, 316, 412 and 524 bits (246–248/256 direct, 16/16 KEM) while keeping all unused tail-padding bits at zero.

Fix: Remove `o[size - 1] &= 0x07;` from `message_random2` in `src/ffi/ffi_vec.c` across all eight trees. (Because `message_random2` alters encapsulated plaintexts, KAT outputs will change.)

### Reproducing

```sh
sh kem-04/reproduce_message_mask_bug.sh
```

The script verifies the cited lines across all eight trees, builds `kem-04/reproduce_message_mask_bug.c` for all eight unmodified trees and four patched reference controls, and checks direct bit coverage, tail padding and end-to-end KEM/PKE decryption. It takes about 25 seconds.

## kem-04-10: Unsynchronized cold-start field and modulus initialization exposes secret vectors and enables passive shared-secret recovery

Severity: High
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations (byte-identical initialization, finite-field, quotient-ring and scheme sources in all eight trees); purely single-threaded and already-warmed processes are unaffected
Discovery: Moderate
Exploitation: During cold-start concurrency, raced `kem_keygen` publishes verbatim secret `(y0, y1)` in `pk` (100% of weak keys) and allows a passive eavesdropper using `x = 0` to recover exact `m` and honest `ss1` from `(pk, ct)` alone on 100% (60/60) of subsequent encapsulations; cold-start raced `kem_enc` on a valid `pk` likewise leaks exact `m` and `ss1` to the same passive `x = 0` eavesdropper (27/30 at BAG-Piglet-128 and 9/9 at BAG-Piglet-256 under `-O3 -mpclmul -DBAG_PIGLET_KAT=1` with mutex-serialized DRNG, vs 0 in warm and single-thread controls); the intended recipient's `kem_dec` returns an implicit-rejection key
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (passive recovery impact on both `kem_keygen` and `kem_enc` established during audit verification)
Date: 2026-12-26
Original source: [GitHub issue #408](https://github.com/ngcc-dev/ngcc-harness/issues/408)

All eight submitted trees (`{Reference,Optimized}_Implementation/bag_piglet{128,256,384,512}`) share byte-identical lazy initialization code. `kem_keygen`, `kem_enc` and `kem_dec` call `ensure_field_initialized()` (`src/kat/KEM_AlgorithmInstance.c:9–16`), which guards `ffi_field_init()` with an unsynchronized `static int initialized = 0;`. `ffi_field_init()` (`src/ffi/ffi_field.c:12–33`) uses an unsynchronized global `int init = 0;` and sets `init = 1;` at `:19` before calling `rbc_field_init()` (`:20`, which increments `rbc_modulus_exponents_count` unlocked at `src/rbc/rbc_elt.c:18–19,37–46`), `rbc_qre_init_modulus()` (`:23`) and `ideal_modulo` setup (`:24–31`). `rbc_qre_init_modulus()` (`src/rbc/rbc_qre.c:3–39`) clears and rebuilds `rbc_qre_modulus` and `rbc_qre_modulus_degree` without locking; `rbc_poly_sparse_init()` (`src/rbc/rbc_poly.c:20–33`) publishes `*p = malloc(...)` before writing `coeffs_nb` and `coeffs`; and `rbc_qre_init()` (`src/rbc/rbc_qre.c:33–39`) returns `*p = NULL` whenever `rbc_qre_modulus_degree == 0`. Inside `ffi_vec_mul()` (`src/ffi/ffi_vec.c:381–398`), a thread observing `rbc_qre_get_modulus_degree() != size` re-enters `rbc_qre_init_modulus()` unlocked, and if `left`, `right` or `result` is `NULL` (`ffi_vec.c:393–398`) or `rbc_poly_mulmod_sparse()` sees `modulus == NULL || modulus->coeffs_nb == 0` (`src/rbc/rbc_poly.c:150–155`), multiplication silently zeroes its output vector without returning an error.

Two distinct cold-start concurrency paths both return `rc = 0` and enable full passive recovery of the honest plaintext `m` and shared secret `ss1` from public `(pk, ct)` alone:

- **Raced `kem_keygen`:** When `ffi_vec_mul(&s[i], &x[0], &h[i], PARAM_N)` silently outputs zero (`src/scheme/bag_piglet.c:118–121`), `pk = (pk_seed, s[0], s[1])` publishes the secret noise vectors `s[0] = y[0]` and `s[1] = y[1]` bit-for-bit verbatim (publicly recognizable from `pk` alone via `rank(s[0]) <= WEIGHT_Y1_VALUES` and `rank(s[1]) <= WEIGHT_Y2_VALUES`). Because `s = 0·h + y`, `x_fake = 0` is a valid PKE decryption key for `pk`: for any later single-threaded honest encapsulation under `pk`, `combined_v = m·G + y[0]·r2_0 + y[1]·r2_1 + e` has strictly lower error rank than normal decryption. A passive eavesdropper holding only `(pk, ct)` constructs `sk_zero = (pk_seed, x = 0)`, runs `bag_piglet_pke_decrypt(m, ct, sk_zero)` (`bag_piglet.c:325–380`), and evaluates the public KDF (`src/common/ccakem.c:47–72`) to recover exact `m` and exact honest `ss1`.
- **Raced `kem_enc` on a valid `pk`:** When cold-start threads call `kem_enc(pk)` concurrently on an already valid public key, `ffi_vec_mul(&v[k], &s[i], &r2[i + k * BLOCK], PARAM_N)` silently outputs zero (`bag_piglet.c:264–273`), yielding `combined_v = m·G + e`. The same passive eavesdropper using `sk_zero = (pk_seed, x = 0)` on `(pk, ct)` directly recovers exact `m` and exact honest `ss1` with no race in `kem_keygen`.

All live tests ran on unmodified `bag_piglet128` and `bag_piglet256` at shipped flags (`-O3 -mpclmul`) without sanitizers, with `-Wl,--wrap=get_random_number` mutex serialization whenever `-DBAG_PIGLET_KAT=1` was set, and supplying only `(pk, ct)` to the eavesdropper:

- In forked 16-thread cold-start sweeps at `-O3 -mpclmul -DBAG_PIGLET_KAT=1` (mutex DRNG), `cold_enc_race` on a valid `pk` hit 11/100 trials (30/1,600 mismatches) at BAG-Piglet-128 with **27/30 (90.0%)** passive `ss1` recoveries (`0/99` on healthy ciphertexts, `0` crashes) and 2/40 trials (9/640 mismatches) at BAG-Piglet-256 with **9/9 (100%)** passive `ss1` recoveries (`0/40` healthy, `0` crashes); single-thread (`50 × 1`) and pre-warmed (`100 × 16` at 128, `40 × 16` at 256) controls had `0` mismatches and `0` recoveries. Under OS `getrandom` (`-O3 -mpclmul`, non-KAT), forked `cold_keygen_race` at BAG-Piglet-128 hit 1/100 trials (`1/1,600` weak key, `1/1` verbatim `(y0, y1)`, `1/1` passive `ss1` recovery), while `cold_enc_race` had `1` crash in `100` trials and single/warm controls had `0` errors.
- In fresh `exec()` 16-thread `cold_keygen_race` sweeps on BAG-Piglet-128 (testing `5` fresh single-threaded honest encapsulations per weak key), `-O3 -mpclmul` (OS-RNG) hit 1/100 trials (`4` weak keys, `4/4` verbatim `(y0, y1)`, `20/20` passive `ss1` recoveries), `-O2` (OS-RNG) hit 2/100 (`7` weak keys, `7/7` verbatim `(y0, y1)`, `35/35` recoveries), and `-O2 -DBAG_PIGLET_KAT=1` (mutex DRNG) hit 1/100 (`1` weak key, `1/1` verbatim `(y0, y1)`, `5/5` recoveries) — totalling **12/12 (100%)** verbatim `(y0, y1)` exposures and **60/60 (100%)** passive `ss1` recoveries, vs `0` weak keys and `0` recoveries in `50 × 16` warm controls and `0` recoveries on healthy keys.
- Secondary sanitizer checks (`-DBAG_PIGLET_KAT=1`, mutex DRNG): ThreadSanitizer (4 threads) exited `rc = 66` with `9` data-race warnings on cold start (`KEM_AlgorithmInstance.c:14`, `ffi_field.c:18`, `rbc_qre.c:58`, `rbc_poly.c:151,158`, `rbc_elt.c:156,157`) vs `rc = 0` (`0` warnings) when warmed; ASan/LSan (8 threads) leaked `36` B in `2` allocations on cold-start trial `15` (`rc = 77`) vs `0` leaks when warmed.

Caveats: only the cold-start initialization window is affected; purely single-threaded and already-warmed processes are unaffected. In both paths the intended recipient's `kem_dec` re-derives the true secret and returns the implicit-rejection key (`ss2 != ss1`), while the passive eavesdropper recovers the encapsulator's exact `m` and `ss1` (matching `kem-04-7` and `kem-32-9`). The ICCS API makes no thread-safety promise.

Fix: Guard `ensure_field_initialized()`, `ffi_field_init()`, `rbc_field_init()` and `rbc_qre_init_modulus()` with `pthread_once` / C11 `call_once`, finish populating `rbc_modulus_exponents` and `rbc_qre_modulus` before publishing them, and remove the unlocked `rbc_qre_init_modulus()` re-entry from `ffi_vec_mul()`.

### Reproducing

```sh
sh kem-04/reproduce_cold_init_passive_recovery.sh
```

The script verifies the unsynchronized initialization and silent-zero `ffi_vec_mul` paths across all eight trees, then compiles unmodified `Reference_Implementation/bag_piglet128` at shipped `-O3 -mpclmul` without sanitizers. It confirms unpaced cold-start `kem_enc` passive `ss1` recovery on a valid `pk` under `-DBAG_PIGLET_KAT=1` with mutex-serialized DRNG, and confirms `kem_keygen` verbatim `(y0, y1)` publication plus `100%` passive `ss1` recovery on fresh honest encapsulations under the OS-RNG build (running both an unpaced sweep and a delay-only scheduling-pause confirmation at `rbc_poly_sparse_init` without modifying BAG-Piglet code or memory), alongside single-thread and pre-warmed controls. It takes about 10 seconds.

## kem-04-11: ffi_vec_set_random_from_support_using_shake eliminates zeros with 2x index-periodic bias, reuses XOF offset 0, and reduces pivot indices modulo n without rejection

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; reference and optimized implementations (byte-identical `src/ffi/ffi_vec.c` and `src/scheme/bag_piglet.c` in all eight trees; `Additional_Implementation` is empty)
Discovery: Moderate
Exploitation: None demonstrated; under an independent non-pivot coordinate model, zero replacement in all secret and error vectors (`x`, `y1`, `y2`, `r1`, `e`, `r2`) sums to 90.5–112.0 bits of marginal Shannon-entropy loss on encapsulation (independent-coordinate zero-avoidance lower bound ≥ 1 − 2^-67) and 2.74–14.62 bits on key generation (0.747–0.9995), while coordinate couplings (ordered pivots, fixed-rank constraints, shared supports, XOF offset-0 reuse) make exact joint entropy loss and joint TVD differ from the independent-marginal sum; zero elimination leaves every generated vector zero-free, placing 100% of generated instances outside Algorithm 1 and Theorem 3.1's uniform-support assumptions, and XOF offset-0 reuse makes the first non-pivot coordinate 100% deterministically determined by pivot-index parities on collision-free even-`n` draws (`bag_piglet256`, `bag_piglet384`)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #479](https://github.com/ngcc-dev/ngcc-harness/issues/479)

Section 1.2 (`kem-04-spec.pdf`, PDF p. 5 / printed p. 4) and Algorithm 1 (PDF p. 6 / printed p. 5) sample key-generation secrets `(x, y1, y2)` uniformly from `S_a^{3n}(F_{q^m})` and encryption randomness `(r1, e, r2)` uniformly from `S_b^{4 n n_1}(F_{q^m})`, and Theorem 3.1 (PDF pp. 13–14 / printed pp. 12–13) relies on uniform-support `(3,1)-DIRSD` and `(4,2)-DIRSL` instances. All eight submitted trees (`{Reference,Optimized}_Implementation/bag_piglet{128,256,384,512}`; `Additional_Implementation` is empty) share byte-identical `src/ffi/ffi_vec.c` and `src/scheme/bag_piglet.c`, where `bag_piglet_pke_keygen` (`bag_piglet.c:91–94,108–116`) and `bag_piglet_pke_encrypt` (`:208–211,224–227,244–254`) sample all seven secret and error vectors through `ffi_vec_set_random_from_support_using_shake` (`src/ffi/ffi_vec.c:107–162`). That sampler contains three compounding defects absent from its DRNG sibling `ffi_vec_set_random_from_support` (`ffi_vec.c:302–348`):

- **Zero elimination and 2x index-periodic bias (`ffi_vec.c:145,154–158`):** For every non-pivot coordinate `i`, line 145 pre-fills `o->data[i] = support[i % rank]` before XORing random support basis elements (`:146–150`), and lines 154–158 then overwrite every coordinate that cancelled to zero with `support[i % rank]`. Under an independent non-pivot coordinate model, each non-pivot coordinate takes `0` with probability `0` and `support[i % rank]` with probability `2 / 2^r` (twice the uniform `1 / 2^r`), losing `2^{1-r}` bits of Shannon entropy per non-pivot coordinate. Summing that per-coordinate loss across non-pivot coordinates gives **101.0 / 112.0 / 102.0 / 90.5 bits** across encryption `(r1, e, r2)` and **14.62 / 6.75 / 4.64 / 2.74 bits** across key generation `(x, y1, y2)`, with an independent-coordinate lower bound `1 − (1 − 2^{-r})^M` (multiplied across blocks for multi-rank encryption) on avoiding zero — `≥ 1 − 2^-67` across all four sets for encryption and `0.9995` down to `0.747` for key generation, already reflecting the massive missing-zero event `P(0) = 0` — while boosting pairwise same-residue coordinate equality up to `1.50x` (at `r = 2`). These sums and bounds are **not** exact *joint* Shannon entropy losses or exact *joint* TVDs of complete fixed-rank vectors: ordered pivots, fixed-rank constraints, shared supports, and XOF offset-0 reuse couple coordinates so exact joint entropy loss and joint TVD differ from the independent-marginal sum (for example, on `F_2, r = 1, n = 2`, exact joint entropy loss is `log_2(3) ≈ 1.585` bits versus a `1`-bit marginal sum).
- **XOF offset-0 reuse (`ffi_vec.c:114–115,127–131,140`):** After reading `random_position` from `output[0 .. 2*rank-1]` (and refilling via `output + count` on collisions), line 140 copies `random_lin_comb` from `output` (offset 0) instead of `output + count`. The first non-pivot coordinate (`k = 0`) therefore reuses the exact bytes `output[0 .. rank-1]` that placed the pivots, and `k = 1` reuses `output[rank .. 2*rank-1]` (copied into `random_position` with `count = 2*rank`, though consumed by pivot placement only when a collision occurs in the first `rank` draws). On the even-length sets (`bag_piglet256` `n = 78`, `bag_piglet384` `n = 106`), `(output[j] % n) mod 2 = output[j] mod 2`, so whenever the first `rank` pivot draws are collision-free, the pivot-index parities 100% deterministically determine the `k = 0` non-pivot coordinate.
- **Unrejected byte-modulo pivot indexing (`ffi_vec.c:121–122`):** Pivot placement computes `position % size` directly on uniform bytes without the `position < size * (256 / size)` rejection check present in `ffi_vec_set_random_from_support` (`:314`), over-weighting pivot residues `0 .. (256 mod n) − 1` (`0..40`, `0..21`, `0..43`, `0..5`) by `+20.0%`, `+33.3%`, `+50.0%` and `+50.0%` per draw.

In live builds at shipped `-O3 -mpclmul` across all eight unmodified trees versus four patched reference controls (with all three defects fixed in temporary copies of `ffi_vec.c`), unmodified trees produced `0` zero coordinates in direct sampling (at both `WEIGHT_R1_VALUES` and `WEIGHT_X_VALUES`) and `0/8600`, `0/15600`, `0/21200` and `0/25000` zero coordinates in `x` across 200 end-to-end `bag_piglet_pke_keygen` calls per set, measured `P_np(support[i % rank]) ≈ 2 / 2^r` (50.0%/12.5% at 128, 25.0%/3.13% at 256, 12.5%/1.56% at 384, 12.5%/0.78% at 512), kept `k = 0` and `k = 1` 100% invariant when flipping `output[2*rank ..]` (with 100.00% pivot-parity prediction of `k = 0` on collision-free draws for `bag_piglet256` and `bag_piglet384`), and exhibited clear low-residue excess for `support[0]` on `i < 256 mod n` (`i % r != 0`). All four patched reference controls eliminated all three defects (`P_np(0) ≈ P_np(support[i % rank]) ≈ 1 / 2^r`, nonzero keygen zero counts, 0% invariance on flipping `output[2*rank ..]`, ~`1/2^r` pivot-parity hits, and near-1.0 modulo ratios). Unlike `kem-04-9` (plaintext-only 5-bit mask leaving Theorem 3.1 unaffected), this biases every secret and error vector and places 100% of instances outside Theorem 3.1's uniform-support assumptions, hence Medium (matching `kem-02-11`, `kem-17-11` and `kem-19-11`); no standalone key-recovery or distinguishing attack exploiting this bias is demonstrated.

Fix: In `ffi_vec_set_random_from_support_using_shake` (`src/ffi/ffi_vec.c` across all eight trees), restore the `position < size * (256 / size)` rejection check (`:122`, matching `:314`), copy `random_lin_comb` from `output + count` (`:140`) with explicit bounds checks on refills against the caller's `random_stride` (`bag_piglet.c:83–84,200–201`; normal non-refill usage fits well within `random_stride`, e.g., 164/126 vs 282/280 bytes at 128 and 952/610 vs 2173/2161 bytes at 512), and remove both the index-periodic pre-fill (`:145`) and the zero-replacement loop (`:154–158`) — or replace the pivot construction with a uniform rank-`r` support sampler. Because this changes generated keys and ciphertexts, KAT outputs will change.

### Reproducing

```sh
sh kem-04/reproduce_support_sampler_bias.sh
```

The script verifies byte-identity of `src/ffi/ffi_vec.c` and `src/scheme/bag_piglet.c` and the cited lines across all eight trees, then compiles and runs all eight unmodified trees (`-O3 -mpclmul`) alongside four patched reference controls in a temporary directory, checking zero elimination, 2x index-periodic bias, end-to-end keygen zero counts, XOF offset-0 reuse (including even-`n` pivot-parity prediction of `k = 0`), and unrejected byte-modulo pivot bias. It takes about 17 seconds.

## kem-04-12: Lemmas 3.1 and 3.2 state passive IND-CPA bounds without decapsulation queries or DFR, Section 3.1 inverts the classical-to-quantum implication, and Lemma 3.2 is vacuous at BAG-Piglet-128's 80-bit quantum target

Severity: High
Status: Proof gap
Layer: Design
Affected: BAG-Piglet specification (kem-04-spec.pdf §2.2 printed p. 9 / PDF p. 10 and §3.1 printed pp. 13–14 / PDF pp. 14–15); all four parameter sets (IND-CCA2 omission and inverted QROM implication), with numerical Lemma 3.2 vacuity on BAG-Piglet-128 at Q = 2^80
Discovery: Moderate
Exploitation: Proof gap only; no new cryptanalytic attack demonstrated beyond kem-04-2 and kem-04-3
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #566](https://github.com/ngcc-dev/ngcc-harness/issues/566)

Section 3.1 of `kem-04-spec.pdf` (printed pp. 13–14 / PDF pp. 14–15) is the exact sibling of `kem-03-10` and exhibits the same four specification proof defects when claiming `IND-CCA2` security for `BAG-Piglet.KEM` in the ROM and QROM via `SFO[PKE, G, H, len_salt]` (`[10]`):

1. **Passive `IND-CPA` bounds in place of `IND-CCA2` (Lemmas 3.1 and 3.2, PDF pp. 14–15):** Both Lemma 3.1 (ROM) and Lemma 3.2 (QROM) copy passive `IND_{n_c,n_u}-CPA` bounds from `[10]`, omitting decapsulation-oracle queries `q_D`, decapsulation simulation, and the decryption-failure rate `delta(n_u)` (which is `2^-82.2` on coded `bag_piglet128`, `kem-04-4`), while mismatching Algorithm 2's `K(ξ, ct')` rejection key (`kem-04-2`) and `ccakem.c`'s KDF framing (`kem-04-6`), yet asserting *"Apparently, by the above lemma, BAG-Piglet.KEM ... is an IND-CCA2 secure key encapsulation mechanism."* Lemma 3.2 also copy-pastes *"in the random oracle model"* and leaves `eCO.Ext` undefined.
2. **Inverted classical-to-quantum implication (§3.1, PDF p. 15):** Under *"IND-CCA Security for BAG-Piglet.KEM under QROM"*, §3.1 states *"Since classical computers are special cases of quantum computers, the aforementioned reduction naturally holds in the quantum model. Therefore, we provide no additional reduction proof in this section."* Quantum security implies classical security, not vice versa.
3. **Vacuous Lemma 3.2 QROM bound on `bag_piglet128` at `Q = 2^80`:** Across `bag_piglet{128,256,384,512}` (`src/scheme/parameters.h`), nominal plaintext bit lengths are `k·m = 141, 316, 412, 524` bits, reduced by `kem-04-9`'s 5-bit `message_random2` mask to `136, 311, 407, 519` effective bits. At NGCC's 80-bit quantum target (`t = 1, q_G = 0, d = q_H = Q = 2^80`), Lemma 3.2's additive term `4 sqrt(d t (q_H + q_G) / |M|)` on `bag_piglet128` evaluates to **`2^{+11.5} ≈ 2,896.3 > 1`** nominally (vacuous above `Q = 2^{68.5}`) and **`2^{+14.0} = 16,384 > 1`** under `kem-04-9`'s effective `2^136` plaintext space (vacuous above `Q = 2^{66.0}`). On `bag_piglet256/384/512`, that term at `d = q_H = 2^{128, 192, 256}` is `2^-28.0 / 2^-12.0 / 2^-4.0` (`2^-25.5 / 2^-9.5 / 2^-1.5` with `kem-04-9`), though `IND-CCA2` decapsulation simulation is omitted at every level.
4. **Zero denominator in §2.2 DFR formula (printed p. 9 / PDF p. 10):** Prints `(q^j - q^j)` in the denominator of the augmented Gabidulin DFR product.

Rated `High / Proof gap / Design` under `security/REPORT_CLASSIFICATION.md:109–114,178–194`: the candidate-specific Lemma 3.2 bound becomes vacuous at `Q = 2^80` (and earlier under `kem-04-9`'s effective plaintext space), below the evaluation ceiling, even though no concrete attack follows.

Fix: Replace Lemmas 3.1 and 3.2 with explicit `IND-CCA2` FO/SFO reductions in the ROM and QROM that bind the received ciphertext (`kem-04-2`) and include `q_D` and `delta(n_u)` (`kem-04-4`), supply a post-quantum PKE reduction in §3.1, enlarge `|M|` (and fix `kem-04-9`) so `bag_piglet128` remains `< 1` at `Q = 2^80`, and correct `(q^j - q^j)` in §2.2.

### Reproducing

```sh
python3 kem-04/reproduce_lemma31_32_cca_qrom_gap.py
```

The standalone script checks all eight Reference and Optimized `parameters.h` and `ffi_vec.c` trees (and verifies PDF/Markdown anchors when present), evaluates nominal and `kem-04-9`-adjusted Lemma 3.2 bounds across all four sets, and verifies the classical-vs-quantum implication counterexample (< 1 second).

## kem-04-13: rbc_vec_get_rank returns 0 on calloc failure, silently breaking rank checks across key generation, encapsulation, and decapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Piglet-128, -256, -384 and -512; all eight Reference_Implementation and Optimized_Implementation trees (byte-identical src/rbc/rbc_vec.c and src/ffi/ffi_vec.c)
Discovery: Moderate
Exploitation: A single candidate-owned fixed-size calloc failure (88–3,120 B) inside rbc_vec_get_rank makes kem_keygen return 0 with a mismatched (pk, sk) key pair (rt_match = 0), kem_enc return 0 with a ciphertext implicitly rejected by kem_dec (rt_match = 0), or kem_dec return 0 with the implicit-rejection key K(xi, check_ct) on an honest ciphertext; persistent OOM in the rank-sampling while loops reads past the 4,096-byte XOF buffer and faults (SIGSEGV); no secret key or session key is recoverable from public data
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #569](https://github.com/ngcc-dev/ngcc-harness/issues/569)

Across all eight Reference and Optimized trees, `rbc_vec_get_rank` (`src/rbc/rbc_vec.c:49–54`, byte-identical across all trees) is the sole candidate-owned allocation site that lacks an `abort()`/`exit(EXIT_FAILURE)` guard (compare `kem-04-7`), returning `0` whenever `calloc((size_t)size * words, sizeof(uint64_t))` (`88`–`3,120` B) returns `NULL` and thereby conflating out-of-memory with mathematical rank `0`. Its callers in `src/ffi/ffi_vec.c` — `ffi_vec_set_random_full_rank_using_shake` (`:165–179`), `ffi_vec_set_g_using_shake` (`:181–204`), and `ffi_vec_recover_part_error_support` (`:206–220`) — never distinguish OOM from rank `0`:

- **`kem_keygen` (`src/scheme/bag_piglet.c:64,79`):** A single failed `calloc` shifts the local XOF chunk counter `count` while generating `g` or the secret support, writing a public key `pk` that no longer matches the master seed stored in `sk` (while secret `(x, y)` are still expanded from secret `sk_seed`), and returns `0` (`rt_match = 0`).
- **`kem_enc` (`bag_piglet.c:174,196`):** A single failed `calloc` shifts `count` for `g` or encryption support sampling and returns `0` with a ciphertext implicitly rejected by `kem_dec` (`rt_match = 0`), while `ss` remains blinded by fresh secret `(m, θ)`.
- **`kem_dec` (`bag_piglet.c:358`, `src/common/augabidulin.c:99`):** A single failed `calloc` corrupts `g` or drops an independent error-tail basis vector, causing FO re-encryption mismatch and returning `0` with the secret implicit-rejection key `K(ξ, check_ct)` (`ss_dec != ss_enc`).
- **Persistent OOM:** In `ffi_vec_set_random_full_rank_using_shake` and `ffi_vec_set_g_using_shake`, `while (rank != rank_max)` increments `count` without bound whenever `rbc_vec_get_rank` keeps returning `0`, reading past the 4,096-byte XOF buffer until the process faults with `SIGSEGV`.

Because no outsider can recover any secret key or shared secret from public data (`Q1 = No` under the allocation-failure rule), severity is Low.

Fix: Make `rbc_vec_get_rank` report allocation failure distinctly from rank `0` (for example returning `-1` through `rbc_vspace_get_rank` and `ffi_vec_get_rank` and propagating an error out of `kem_keygen`, `kem_enc`, and `kem_dec`), and bound `count * chunk_size` in `ffi_vec_set_random_full_rank_using_shake` and `ffi_vec_set_g_using_shake` against the caller's XOF buffer size.

### Reproducing

```sh
sh kem-04/reproduce_rank_calloc_fail_open.sh
```

The standalone witness checks byte-identity across all eight Reference and Optimized trees, compiles unmodified Reference and Optimized `bag_piglet128` in a temporary directory with `-Wl,--wrap=calloc`, and verifies single-site OOM fail-open behavior across `kem_keygen`, `kem_enc`, and `kem_dec` plus persistent-OOM `SIGSEGV` against unfaulted controls (< 2 seconds).

## kem-04-14: Field reduction branches on secret upper limbs in shipped -mpclmul builds, and portable field multiplication branches per secret bit

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BAG-Piglet-128, -256, -384 and -512; all eight Reference_Implementation and Optimized_Implementation trees (byte-identical `src/rbc/rbc_elt.c`, and `CMakeLists.txt` when present)
Discovery: Trivial
Exploitation: Local branch trace during `kem_dec` across both build modes (46,029 GCC and 35,100 Clang Valgrind Memcheck errors in `rbc_elt_reduce` at shipped CMake `-O3 -mpclmul` on `bag_piglet128`, and 710,887 errors across `rbc_elt_mul` and `rbc_elt_reduce` in non-PCLMUL `-O2` builds); no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note on `rbc_elt_reduce` by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #593](https://github.com/ngcc-dev/ngcc-harness/issues/593)

All eight submitted trees (`{Reference,Optimized}_Implementation/bag_piglet{128,256,384,512}`) share byte-identical `src/rbc/rbc_elt.c`, `Makefile`, and `CMakeLists.txt`. On x86/x86-64, all eight candidate `CMakeLists.txt` files compile at `-O3` and automatically enable `-mpclmul` (`RBC_USE_PCLMUL == 1`), whereas the `#else` portable fallback (`RBC_USE_PCLMUL == 0`) is compiled by the evaluation harness (`gcc -O2` without `-mpclmul`) and on non-x86 CMake targets. Both build modes execute secret-dependent branches during `kem_dec`:

- **Shipped x86-64 CMake `-O3 -mpclmul` builds (`RBC_USE_PCLMUL == 1`, all `8 / 8` Reference and Optimized trees):** Although `_mm_clmulepi64_si128` eliminates the `rbc_elt_mul` bit loop, `rbc_elt_mul` (`rbc_elt.c:208`), `rbc_elt_sqr` (`:235`), and `rbc_elt_inv` call `rbc_elt_reduce(o, tmp)` (`:126–167`), whose unbounded `for (;;)` loop tests `if (high_nonzero == 0) break;` (`:148`), exiting early after `0`, `1`, or `2` passes according to the upper bits of secret unreduced products. End-to-end `bag_piglet128` `kem_dec` (`sk` tainted) at `-O3 -mpclmul` reports `46,029` Valgrind Memcheck errors (`59` contexts) under GCC 15.2 and `35,100` errors (`87` contexts) under Clang 21.1.8 at `rbc_elt.c:148` versus `0` untainted.
- **Non-`-mpclmul` builds (`RBC_USE_PCLMUL == 0`, harness `-O2` and non-x86 targets):** `rbc_elt_mul(o, e1, e2)` (`:190–205`) additionally branches on every bit `0 .. RBC_FIELD_M - 1` of `e1` (`if ((e1[i / 64] >> (i % 64)) & 1U)` at `:191`, compiled to `bt; jae` by GCC and Clang), and `src/scheme/bag_piglet.c:119,361` passes secret `x[0]` directly as `e1` (plus secret `r2`/`m` in FO re-encryption), yielding `710,887` Valgrind errors (`55` contexts) in GCC `-O2` `kem_dec` versus `0` untainted. (`rbc_elt_inv:240` also branches on `if (rbc_elt_is_zero(e))`.)

`kem-04-spec.pdf` makes no constant-time claim, no physical timing channel is measured, x86-64 already ships `-mpclmul`, and making `rbc_elt_reduce` fixed-pass alongside masked `#else` multiplication is a local ~12-line repair with zero KAT change, hence Low.

Fix: Replace `for (;;)` and `if (high_nonzero == 0) break;` in `rbc_elt_reduce` (`src/rbc/rbc_elt.c:135–160`) with a fixed 2-iteration loop, mask `e2[j]` in the `#else` branch of `rbc_elt_mul` (`:190–205`) via `uint64_t mask = 0ULL - bit;` behind a compiler value barrier, and remove the zero-check early return from `rbc_elt_inv`.

### Reproducing

```sh
sh kem-04/reproduce_rbc_elt_reduce_mul_branch.sh
```

The standalone witness checks byte-identity of `src/rbc/rbc_elt.c` (and `CMakeLists.txt` / `Makefile` when present) across all eight Reference and Optimized trees, inspects GCC and Clang disassembly at both `-O2` and `-O3 -mpclmul` against a fixed-2-pass + masked control, and runs Valgrind Memcheck on end-to-end `bag_piglet128` `kem_dec` (~4 seconds).

## kem-04-15: rbc_vec_get_rank performs variable-time binary Gaussian elimination on secret support and decrypted error vectors

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BAG-Piglet-128, -256, -384 and -512; all eight Reference_Implementation and Optimized_Implementation trees (byte-identical `src/rbc/rbc_vec.c`, `src/ffi/ffi_vec.c`, `src/scheme/bag_piglet.c`, and `src/common/augabidulin.c`)
Discovery: Moderate
Exploitation: Local branch and instruction-count leakage (5.82x Callgrind `Ir` variation in `rbc_vec_get_rank` across accepted full-rank vectors on `bag_piglet128`, plus ~30 non-rejecting incremental rank tests on decrypted `error_suffix` during `kem_dec`); no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #615](https://github.com/ngcc-dev/ngcc-harness/issues/615)

Across all eight Reference and Optimized trees, `rbc_vec_get_rank(v, size)` (`src/rbc/rbc_vec.c:49–94`, reached via `ffi_vec_get_rank` → `rbc_vspace_get_rank`) performs binary Gaussian elimination with outer loop `for (int32_t col = RBC_FIELD_M - 1; col >= 0 && rank < size; --col)` (`:63`), scanning rows with `while (pivot < size && ... == 0) ++pivot;` (`:65`), skipping zero columns (`if (pivot == size) continue;` at `:69`), conditionally swapping rows (`if (pivot != rank)` at `:73`), and conditionally XORing rows (`if (r != rank && bit)` at `:82`). While `ffi_vec_set_g_using_shake` (`src/ffi/ffi_vec.c:189`) runs on public `pk_seed`, two callers operate on secret data:

1. **`ffi_vec_set_random_full_rank_using_shake` (`src/ffi/ffi_vec.c:175`):** Invoked on long-term secret support `support_total_1` in `bag_piglet_pke_keygen` (`src/scheme/bag_piglet.c:79`) during `kem_keygen` **and re-executed from static `master_seed` on every `kem_dec`** (`src/common/ccakem.c:130`), and also invoked on secret encryption support `support_total_2` in `bag_piglet_pke_encrypt` (`bag_piglet.c:196`) during `kem_enc` **and `kem_dec` FO re-encryption** (`ccakem.c:134`). Because the outer loop terminates as soon as `rank == size`, **even immediately accepted full-rank (`rank == 4`) vectors** execute between `4` and `47` column iterations depending on where the accepted basis pivots lie: across `2,000` calls on `bag_piglet128`, Callgrind measures `748,470 Ir` (pivots in columns `46..43`) versus `4,356,470 Ir` (pivots in columns `3..0`), a **`5.82x` instruction-count ratio across accepted full-rank inputs** (`5.63x–5.73x` over full-program 10k-call harnesses) at both `-O2` and shipped CMake `-O3 -mpclmul`.
2. **`ffi_vec_recover_part_error_support` (`src/ffi/ffi_vec.c:213`, called from `augabidulin_code_decode` at `src/common/augabidulin.c:99` during `kem_dec`):** Involves no rejection/discard loop at all, executing ~30 incremental rank checks on coordinates of the decrypted secret `error_suffix` (`v + x·u`) and branching on `if (ffi_vec_get_rank(o, count + 1) == current_rank + 1)`. (Tainting `sk` at the `kem_dec` boundary is laundered earlier by `uchar_array_to_ffi_vec` at `ffi_vec.c:61`; re-tainting `word` at `augabidulin_code_decode` under `-O3 -mpclmul` produces `45,101` Valgrind Memcheck errors across `102` contexts hitting `rbc_vec_get_rank` and `ffi_vec_recover_part_error_support`, while isolated `rbc_vec_get_rank` reports `94` errors under GCC `-O2` and Clang `-O2` vs `0` untainted.)

A corrected fixed-sweep (`col = RBC_FIELD_M - 1 .. 0` without `&& rank < size`) masked Gaussian-elimination control gives `1.00x` Callgrind `Ir` variation and `0` Valgrind errors in the tested isolated microbenchmark. The witness also checks original-versus-patched rank equality on 65,536 exhaustive two-row vectors, 10,000 deterministic multi-row vectors, and an explicit full-rank early-termination case, plus byte-identical `pk`/`sk`/`ct`/`ss` outputs for one deterministic `bag_piglet128` API transcript. This is not a proof of constant-time compilation or of zero KAT change on every parameter set. The outer greedy basis-insertion branch in `ffi_vec_recover_part_error_support` remains unrepaired and is not covered by the masked-control claim, hence Low.

Fix: Sweep all `RBC_FIELD_M` bit columns unconditionally in `rbc_vec_get_rank` (`src/rbc/rbc_vec.c:63–90`) using full-width bitmasks for pivot extraction, a saved rank row, masked two-row swapping with a clamped/full-rank-safe selection, and row elimination. Separately replace the greedy rank-growth branch in `ffi_vec_recover_part_error_support` (`src/ffi/ffi_vec.c:211–218`) with masked basis insertion; the current witness does not implement or validate that outer repair.

### Reproducing

```sh
sh kem-04/reproduce_rbc_vec_get_rank_sidechannel.sh
```

The standalone witness checks byte-identity of `rbc_vec.c` and its callers across all eight Reference and Optimized trees, compares Callgrind `Ir` across two accepted full-rank `bag_piglet128` vectors at `-O2` and `-O3 -mpclmul` against a corrected fixed-sweep masked control, and checks original/patched rank equivalence plus one deterministic API transcript. It runs Valgrind Memcheck on isolated `rbc_vec_get_rank` (GCC and Clang `-O2`) and end-to-end `kem_dec` (`-O3 -mpclmul`). The patched control covers only `rbc_vec_get_rank`, not the outer greedy basis-insertion loop (~3.5 seconds).
