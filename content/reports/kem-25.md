<!-- synchronized report: kem-25/report.md -->
Candidate: NEV
Family: Lattice-based (NTRU/RLWE hybrid)
Archive: [NEV.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/NEV.zip) (SHA-256: `8105c6241a322661411e870a3087338f48f4f5c477a540387b800c08955cc7fd`)

## kem-25-1: Compressed NEV sets omit the implicit rejection required by their security argument

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Compressed NEV-C1-c, NEV-C2-c and NEV-C3-c; reference, AVX2, AArch64 and NEON implementations
Discovery: Trivial
Exploitation: The stated transform argument does not cover the submitted decapsulation behavior; no IND-CCA attack demonstrated
Credit: Yamin Liu and Tianyuan Xie
Date: 2026-10-01
Original source: [NEV team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/)

Section 4 presents three families of parameter sets, NEV-C-1/2/3* (compact,
with ciphertext compression), NEV-R-1/2/3 (recommended) and NEV-D-1/2/3
(DFR-oriented), and offers the uncompressed NEV-C-1/2/3 as an alternative to
compression. Its compression discussion states that the compressed sets
require an implicit-rejection strategy for the security proof. Normative
Algorithm 27, however, returns `bottom` when ciphertext verification fails,
the §5.10 description of NEV-KEM-CCA calls the construction a Fujisaki–Okamoto
transformation with explicit rejection, and that single decapsulation
algorithm covers all nine parameter sets; no implicit-rejection variant is
specified for the compressed ones. All four submitted implementation families
follow Algorithm 27: they compare the reconstructed ciphertext, copy the real
key only when the comparison succeeds, and return the failure flag without
assigning a pseudorandom rejection key (`cca.c:33–51`).

Thus the archived compressed KEMs expose explicit rejection while their stated
compression argument assumes implicit rejection. The inconsistency lies within
the specification itself, and the implementations conform to it; this is why
the finding is a Design-layer proof gap rather than an implementation defect.
Because Algorithm 27 is the normative decapsulation for every set, an
implicit-rejection compressed variant also requires an amended algorithm. The
recommended and DFR-oriented sets, the uncompressed NEV-C-1/2/3 sets, and the
main NEV-KEM-CCA explicit-rejection proof are outside this finding. For the
compressed sets, encryption has no separate randomness term on which the
explicit-rejection proofs' spreadness argument could rely. This is a
substantive proof-to-algorithm mismatch, but explicit rejection alone is not
an IND-CCA break and no candidate-specific key-recovery or distinguishing
attack is shown; the finding is therefore Medium / Proof gap.

In a second private communication relayed on 2026-10-02, the NEV team further
pointed to Remark 5 (printed pp. 15–16; physical pp. 18–19), which presents the
compressed sets only to demonstrate possible efficiency gains and favors the
uncompressed construction for standardization. That clarification reinforces
the limited affected scope; it does not resolve the archived compressed
variants' internal mismatch between §4 and their normative decapsulation
algorithm. The project's performance comparisons therefore use the recommended
NEV-R sets, while retaining the alternative measurements in the detailed
performance record.

### Proposed fixes

The [NEV team response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/)
proposes changing compressed-set decapsulation to implicit rejection. This
section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-25/reproduce_rejection_mismatch.py
```

The certificate checks the specification language and all 48 submitted
`cca.c` copies, including the three compressed sets in each implementation
family, and requires the explicit-return pattern.

## kem-25-2: The sspRLWE reduction treats correlated transformed error as spherical

Severity: Low
Status: Proof gap
Layer: Design
Affected: Theorem 1's general `k=4` sspRLWE hardness argument; all submitted NEV parameter sets use `k=4`
Discovery: Moderate
Exploitation: A stated distributional step in the hardness reduction is false; no distinguisher, decapsulation attack, or key recovery demonstrated
Credit: Haotian (NGCC PKC Forum sender), with ChatGPT assistance
Date: 2026-10-21
Original source: [Haotian's PKC Forum comment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/26RYY4RTBJ2JMXXVYOVQRSVPOVPM2F3Q/) and [harness issue #35](https://github.com/ngcc-dev/ngcc-harness/issues/35)
Follow-up source: [NEV team's acknowledgment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SERNKUKLVVPLBZVSZDFIB6YXWTFM7SQJ/)

Lemma 2 (printed p. 5) says that, for independent spherical discrete Gaussians
`X` and `E`, the error `Y = VX + E` is statistically close to a spherical
Gaussian with `γ² = α² + 2β²`, where `V` is multiplication by
`1 − x^(n/k)`. Theorem 1 (printed p. 10) uses that claim to pass its
transformed error to an sspRLWE solver. But the Gaussian shape matrix is
`α²I + β²VVᵀ`, and `VVᵀ = 2I − S − Sᵀ` for the negacyclic shift
`S = x^(n/k)`. At `k=4`, `S + Sᵀ` has nonzero off-diagonal entries, so this is
not the claimed spherical shape. The cancellation does hold at `k=2`.
Every submitted set uses `k=4`; the issue is therefore in the stated proof,
not merely an unused generalization.

The [NEV team acknowledges](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SERNKUKLVVPLBZVSZDFIB6YXWTFM7SQJ/)
the covariance miscalculation. It says a larger `γ` and an earlier hardness
argument with `γ² = α² + 4β²` can repair the reasoning. At `k=4`, the
eigenvalues of `VVᵀ` are `2 ± √2`, so a reduction choosing its own additive
error with shape `γ′²I − β²VVᵀ` can in principle recover a spherical target
for `γ′² = α² + (2 + √2)β²`, within that older `4β²` margin. This identifies
a concrete repair route, not a completed check of the discrete-Gaussian
smoothing conditions. The team says its concrete parameters were not chosen
from the erroneous constant; §8.4 uses Core-SVP/MATZOV estimates instead.
The loss is to the stated tighter proof, with no shown effect on the chosen
parameters or an attack on the submitted KEM, hence Low.

### Reproducing

```sh
python3 kem-25/reproduce_gaussian_shape_gap.py
```

The certificate checks the frozen lemma and theorem text, confirms the
submitted `k=4` setting, and computes the exact negacyclic matrix identity
and the `2 ± √2` spectrum at a small dimension. It does not establish the
repaired reduction or estimate security at the real parameters.

## kem-25-3: The specified ternary sampler rejects on secret coins

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: NEV-R3 (key generation, encapsulation and decapsulation) and the uncompressed NEV-C1, -C2 and -C3 (encapsulation and decapsulation); reference, AVX2, aarch64 and NEON implementations
Discovery: Moderate
Exploitation: Local branch trace of which secret coin bytes were rejected, including for the decrypted message during re-encryption; no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
Algorithm 13 (`Ternary1/3`, p. 29) samples five ternary coefficients from each pseudorandom byte `r` and discards the byte unless `r < 243`. The code does the same: `ternary3` tests `if (x < 243)` and `poly_bias3_ternary` loops until enough coefficients exist (`sample.c:87–106,198–219`). The parameter sets with `ETA_R` equal to 9 use it for the encryption randomness `r`, and NEV-R3 also for `f` and `g`.

The bytes come from a KDF of the secret coins `ρ`. In decapsulation `ρ′` is derived from the decrypted message and the sampler runs during re-encryption, before the comparison (`cca.c:45`, `owpke.c:136`). About 5% of the bytes are rejected, so the positions of the rejections form a pattern that depends on the secret coins and, for a chosen ciphertext, on the decrypted message. The specification states that execution time is independent of secret values (§9).

The accepted values are not revealed and the effect on total time is small, so the observer is a local branch tracer. No oracle or recovery was built.

Constant-time fix (moderate): draw a fixed surplus of bytes and compact the accepted ones with masks, or use a sampler without rejection.

### Reproducing

```sh
d=kem-25/Implementations/Reference_Implementation/NEV-R3
gcc -O3 -DPARAMS=6 -DUSE_ICCS -w -I"$d" -S "$d/sample.c" -o - | grep -c 'cmpb	\$-14'
```

A nonzero count shows the compiled comparison of a coin byte with 242. This is a compiled-branch witness; no timing was measured.

## kem-25-4: The IND-CCA proofs overstate ciphertext spreadness and omit H3 queries from a QROM bound

Severity: Low
Status: Proof gap
Layer: Design
Affected: Lemma 4 and Theorems 7–10, all parameter sets; Lemma 14 and Theorem 10 (NEV-PKE-CCA in the QROM)
Discovery: Moderate
Exploitation: None; two stated proof bounds are false, and the corrected terms are generic losses of size about `q/2^(κ/2)`
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-11-23
Original source: [Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TMVI4BERLRLJTQI3SRYLY5KCX3WCOEMQ/)
Follow-up source: [NEV team's 2026-11-24 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/OFUTV6VH774B3BT7PURFPHKQH5RIDZRH/)

Encryption expands a `κ`-bit seed `ρ` through a PRG into `r` and the message encoding (§3.2, physical p. 16; Algorithms 16–17). For a fixed key and message there are therefore at most `2^κ` ciphertexts, and one of them has probability at least `2^-κ`. Lemma 4 (physical pp. 47–48) bounds that probability by `ϵ = max Pr[r = r0 : r ← χr]`, which is `(5/16)^512 ≈ 2^-859` for NEV-R1 with `κ = 128`; the proof replaces the PRG output by `χr`. Lemma 4 supplies the terms `qD·ϵ` of Theorems 7 and 9 and `6qD·√ϵ` of Theorems 8 and 10. With `ϵ ≥ 2^-κ` the QROM term reaches 1 at `2^61.4` decapsulation queries for the 128-bit sets.

Theorem 10 (physical p. 49) depends on `qH3` only through `(3/2)√((qH3+1)/2^(n/k))`. Game G11 removes the programming `H3(M*) = y*`, but Lemma 14 (physical p. 98, proof omitted) bounds that step by `(24qH2 + 8qD)·√Adv`, which is zero for an adversary that queries only `H3`. The challenge contains `d* = H3(M*) ⊕ m_b` with 128-bit `M*` in the 128-bit sets. A Grover search for an `H3` preimage of `d* ⊕ m_0`, with about `2^68` queries, finds one with probability at least `1 − (3/4)^8` when `b = 0`, while for `b = 1` no preimage exists with probability above `1/e`. Its advantage exceeds `1/16`, against a stated bound of `2^-29.4` at the specified failure rate. The last coefficient of the bound is 8 in the theorem and 10 in its derivation.

No attack follows. The adversary is a generic search of the 128-bit message space counted in oracle queries, and corrected versions of both terms have the form `q/2^(κ/2)`. That form is already present in the theorems' first term, because the sspRLWE advantage is the probability of guessing `n/k = κ` bits. The defects are errors in the stated bounds, not a candidate-specific loss of security.

In a [2026-11-24 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/OFUTV6VH774B3BT7PURFPHKQH5RIDZRH/), the NEV team agrees that Lemma 14 leaves out the adversary's `H3` queries, and says that the bound is repaired by adding an `H3` term. On Lemma 4 it says that NEV-PKE-OW samples `r` from `χr` directly, that `ρ`, `κ` and the PRG are only notation for the IND-CCA constructions, and that spreadness is required only of the OW-CPA base scheme. That does not close the first gap. Lemma 4 states its bound for `NEV-PKE-OW.Enc(pk, M; ρ)` with `ρ ← {0,1}^κ` (physical p. 47). Both IND-CCA constructions encrypt with a `κ`-bit `ρ` output by `H2` (physical p. 20), and Algorithm 16 samples `r` from `ρ` (physical p. 31). The base scheme that the proofs derandomize therefore has at most `2^κ` ciphertexts for each key and message. The reply does not change the classification: both corrected terms are generic.

### Reproducing

```sh
python3 -c "from math import log2,sqrt,e; print(512*log2(5/16), 64-log2(6), log2(1.5*sqrt((2**68+1)/2**128)), (1/e-(3/4)**8)/2)"
```

The values are `log2 ϵ` for NEV-R1 (−859.17), the `log2 qD` at which `6qD·2^-64` reaches 1 (61.42), `log2` of Theorem 10's `H3` term at `2^68` queries (−29.42), and a lower bound on the adversary's advantage (0.134). The statements are on the physical pages cited; nothing is run against the implementation.

## kem-25-5: The submitted NEV-C2 key distributions give a 2^-141.6 failure bound, not the published 2^-162

Severity: Medium
Status: Confirmed
Layer: Design
Affected: NEV-C2 and NEV-C2* as submitted (Table 2; the `PARAMS` 11 and 2 blocks of all 48 `params.h` copies)
Discovery: Moderate
Exploitation: None demonstrated; about 2^-61.6 failures are expected among 2^80 honest decapsulations with the submitted distributions, and no failure-based key recovery is shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 3
Follow-up source: [NEV team's PKC Forum post of 2026-10-01](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/)

Table 2 (physical p. 22) assigns `(χf, χg) = (B1, T1/8)` to NEV-C2 and NEV-C2* and states a decryption-failure probability of 2^-162. Table 7 (physical p. 61) bases its failure-attack cost on `p* = 2^-173`. Every submitted `params.h` sets `ETA_F 1` and `ETA_G 8` in the `PARAMS` 11 (NEV-C2) and `PARAMS` 2 (NEV-C2*) blocks (`NEV-C2/params.h:22–23, 137–138`). Key generation draws `f′` and `g` from these selectors (`owpke.c:27,34,106,113`; `sample.c:843–879`).

With this assignment, the union bound of §3.2, eqs. (3)–(6) (physical pp. 17–18), is 2^-141.55 for NEV-C2 when evaluated exactly for each sign vector. For NEV-C2* it is 2^-141.32, taking the compression error of `pack.c` as `r`. With `χf` and `χg` exchanged, the same computation gives 2^-163.10; NEV-C1, as a control, gives 2^-161.22 against a published 2^-160. Instrumented reference decryption of NEV-C2 over 1,024,000 coefficients has an rms noise of 26.25. With the two selectors exchanged it is 24.39.

The rate stays below the 2^-128 target set on physical p. 21, so honest failures remain out of reach within 2^80 queries. PQC-X re-implemented the Table 7 method and obtain about 230 classical bits for the submitted sets, under 256. Table 7 prices triggering one decryption failure within 2^80 queries, not key recovery, and that figure was not re-derived here.

### Proposed fixes

In their 2026-10-01 post, the NEV team calls the Table 2 assignment a typo, credits Yamin Liu and Tianyuan Xie for reporting it, and says the intended setting is `(T1/8, B1)`. They also say the published failure probability and security estimates already use the intended setting. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-25/reproduce_failure_rate.py
```

The script needs NumPy. It checks the selectors in all 48 `params.h` copies, then evaluates the bound for NEV-C1 and for the exchanged NEV-C2 as controls, and for NEV-C2 and NEV-C2* as submitted. It takes about 5 seconds.

## kem-25-6: The KEM API ignores declared input lengths and over-reads short buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 12 NEV parameter sets in the reference, AVX2, AArch64 and NEON implementations; executed in the 24 reference and AVX2 trees
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext or public key; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #54](https://github.com/ngcc-dev/ngcc-harness/issues/54)

`kem_enc` and `kem_dec` never use `pk_len_bytes`, `sk_len_bytes` or `ct_len_bytes` (`kat_test/KEM_AlgorithmInstance.c:52–69`, the same in all 48 trees). They pass the pointers to `kem_cca_enc` and `kem_cca_dec`, which read their inputs at compile-time sizes. Encapsulation hashes `KEM_CCA_PK_BYTES` bytes of the public key (`cca.c:26`), and decapsulation parses the full ciphertext in `ow_pke_dec` (`cca.c:41`).

Under AddressSanitizer, an honest ciphertext in a heap buffer one byte short gave a heap-buffer-overflow read during decapsulation. The read was in the ciphertext parser (`poly_frombytes`, `decode2`, `decode16` or `poly_decompress`; for example reference `pack.c:335` at NEV-C1 and `pack.c:437` at the compressed sets). A public key one byte short gave an out-of-bounds read in the public-key hash during encapsulation. All 12 reference and 12 AVX2 builds behaved this way, and full-length inputs ran cleanly and decapsulated to the encapsulated key. The AArch64 and NEON trees use the same wrapper and were checked in source. Callers that pass complete inputs are unaffected.

### Proposed fixes

The [NEV team's 2026-10-01 post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/) lists among its post-submission corrections exact length checks for public keys, secret keys and ciphertexts in the KEM wrappers, with explicit failure codes and cleared outputs. This section records the proposal without evaluating it.

### Reproducing

```sh
sh kem-25/reproduce_short_inputs.sh
```

The script checks all 48 wrappers in source, then builds the 24 x86 trees with AddressSanitizer outside the source tree; full-length inputs are the controls. In the four AVX2 sets that use `poly_bias8_ternary`, `sample.c` is built uninstrumented, so that the separate sampler over-read does not stop key generation first. It takes about 20 seconds.

## kem-25-7: AVX2 key generation over-reads a sampler buffer and relies on an unaligned table being 32-byte aligned

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: AVX2 implementation, all 12 sets (table alignment); NEV-C2, NEV-C3, NEV-C2-c and NEV-C3-c (sampler over-read, also present in the NEON copies)
Discovery: Trivial
Exploitation: Honest key generation reads up to 12 bytes past a stack array, and builds that place `NTT_Y` at 16 mod 32 crash in every key generation; no memory corruption or disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #55](https://github.com/ngcc-dev/ngcc-harness/issues/55)

`poly_bias8_ternary` fills a `3N/8`-byte stack array `buf` (`sample.c:332`). Then, for `i < N/32`, it loads 16 bytes at `buf + 2N/8 + 4i` and uses only the low four (`:352–353`). The last three iterations read 4, 8 and 12 bytes past `buf`. The four sets whose `f` or `g` distribution has parameter 8 run it in every key generation (`params.h`). AddressSanitizer reports the 16-byte read in `kem_keygen` at all four sets; the extra bytes are discarded.

`poly.c` defines the table `NTT_Y` without `ALIGN(32)` (`poly.c:11,13,15,34`) but reads it with the aligned `_mm256_load_si256` (for example `:1048`) in the inversions of key generation. The ABI guarantees it only 16-byte alignment. With the Makefile's flags and KAT program, GCC 15.2 placed `NTT_Y` at 0 mod 32 in all 12 sets. Clang 21 placed it at 16 mod 32 in 9 of 12 (all but NEV-C1, NEV-C1-c and NEV-D1), and each of those programs died of SIGSEGV in `poly_mont2_inverse`. Adding `ALIGN(32)` to `NTT_Y` alone removed every crash.

Neither defect writes memory. The crash is a deterministic denial of service in affected builds, hence Low.

### Proposed fixes

The [NEV team's 2026-10-01 post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/) reports fixing out-of-bounds tail reads in the AVX2 ternary sampler and the alignment of NTT constant tables. This section records the proposal without evaluating it.

### Reproducing

```sh
sh kem-25/reproduce_avx2_sampler_alignment.sh
```

The script checks the cited lines and requires the AddressSanitizer read in the four sampler sets, with AVX2 NEV-C1 as a clean control. It then builds all 12 sets with an x86 Clang. Every build with `NTT_Y` at 16 mod 32 must crash, every aligned one must round-trip, and a copy with `ALIGN(32)` must round-trip in all 12. It takes about 40 seconds; without Clang only the first two parts run.

## kem-25-8: NEV-D3 multiplication wraps unreduced 16-bit sums, and rejected honest ciphertexts give the secret key

Severity: Critical
Status: Probable
Layer: Implementation
Affected: NEV-D3 (`PARAMS` 9), reference and AVX2 implementations; AArch64 and NEON share their `poly.c` (by source)
Discovery: Non-trivial
Exploitation: About one honest decapsulation in 790,000 (reference) or 1,200,000 (AVX2) is rejected, and about 3.1 million rejections, an estimated 2^41.1–2^41.7 honest queries, should give the secret key with a 1.84 GB buffer; single NTT slots were recovered from simulated rejections, one of them with its slot unknown, but the full key and the queries were not run
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-07
Original source: [GitHub issue #150](https://github.com/ngcc-dev/ngcc-harness/issues/150)
Follow-up source: [GitHub issue #151](https://github.com/ngcc-dev/ngcc-harness/issues/151)

`poly_mont_mul` multiplies the 16-coefficient polynomials of 128 NTT slots by two levels of Karatsuba (reference `poly.c:951–982`). `mont_mul8` returns blocks 3 and 11 as unreduced nine-term sums of Montgomery products (`:302`, `:366–373`), and `poly_mont_mul` adds four of them in `int16_t` (`:965–979`). `ow_pke_dec` passes the secret key and ciphertext unreduced in [0, q) (`owpke.c:164`), so the sums average +300 to +1,000 with standard deviation about 5,800 and occasionally wrap. As 2^16 is not a multiple of 3329, decryption then fails and `kem_cca_dec` returns 1 (`cca.c:47–51`). AVX2 has the same unreduced blocks (`poly.c:317`, `:2104–2141`).

With GCC 15.2 and the Makefile flags, 38 of 30 million products of six real secret keys with uniform ciphertexts wrapped in the reference (2^-19.6) and 25 in AVX2 (2^-20.2), always in block 3 or 11. Copies with an exact product accepted the rejected honest ciphertexts. Whether one fails depends on the secret key. Table 2 states 2^-301 (physical p. 22), and §4 aims to make a single failure unreachable within 2^80 queries (p. 21). One reference key generation in 800,000 also gave an unusable public key (`owpke.c:118`).

An attacker that encapsulates honestly knows each ciphertext v and learns which are rejected (`cca.c:21–51`); honest coefficients are uniform in [0, q). A rejection means that in one of the 128 slots the block-3/11 sums of the products `montgomery_reduce(f_k·v_k)` and their Karatsuba partial sums left int16, so that slot's products tend to be large. Squared products, summed through value histograms, rank all q² candidates for each adjacent pair of the middle coefficients f[4..11], and a score with the Karatsuba cross term picks the pair from the best 10,000. Each score must be centred on its exact mean under uniform v, which at 128-fold dilution varies between candidates by about 35 times the signal. With every slot's middle known, t0_11 − t2_3 tags each rejection with its slot, and conditioned scores give f[0..3] and f[12..15].

Our check simulated rejections for single slots of real keys, keeping uniform v whose block-3/11 sums leave int16; that test agreed with the unmodified `poly_mont_mul` on 100,483 near-boundary products across both trees. An overflow of the block-7 Barrett argument in `mont_mul8` (`poly.c:367`) also gives wrong products but is far rarer. With the slot known, 100–220 rejections gave all 16 coefficients of a slot in both trees. With the slot unknown, 4,687 rejections of one reference slot mixed with 595,249 uniform ones, the reporters' 600,000-ciphertext buffer, also gave all 16; tagging kept 4,582 of the slot's rejections and 1,613 others.

The reporters keep 24,000 rejections per slot, 3.07 million in all, for the first stage; our first-stage scores rose from z = 3.3–5.1 at 4,687 per slot to 5.4–8.4 at 9,374. One key's 128 slots wrapped at rates consistent with being equal. The 128-slot recovery and the queries, which also need about 2^41 offline encapsulations, were not run, hence Probable.

Fix: Barrett-reduce block 3 in `mont_mul4` and `mont_double_mul4` before it is stored (reference `poly.c:302,347`, AVX2 `poly.c:317,446`), so that neither block 7 nor the block-3/11 sums of `poly_mont_mul` can leave int16.

### Reproducing

```sh
sh kem-25/reproduce_d3_karatsuba_wrap.sh
NGCC_LONG=1 sh kem-25/reproduce_d3_karatsuba_wrap.sh
sh kem-25/reproduce_d3_wrap_recovery.sh
NGCC_LONG=1 sh kem-25/reproduce_d3_wrap_recovery.sh
```

The first script checks the cited lines, builds both trees and exact-product copies outside the tree, and pins honest ciphertexts that are rejected (about 2 minutes; the long run repeats the 30-million-product counts). The second checks its wrap test against the unmodified `poly_mont_mul` on near-boundary products, then for one pinned key per tree simulates 150 rejections of one slot, confirms each with `poly_mont_mul`, and requires all 16 secret coefficients of the slot; the same recovery on uniform samples that do not wrap must fail. It takes about a minute on eight cores; the long run hides 1,000 rejections of a slot among 16,000 (about 6 minutes).

## kem-25-9: Pt2noise puts the parity block first, so a peer that follows Fig. 4 does not interoperate

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve NEV parameter sets; reference implementation (one `sample.c`, identical in the twelve trees), run for all twelve; the AVX2, AArch64 and NEON `sample.c` keep the parity in block 0 (source)
Discovery: Trivial
Exploitation: None; an encapsulator or decapsulator whose Pt2noise follows Section 3.1 agrees with the submitted code on no shared secret; the noise distribution is unchanged
Credit: Yamin Liu and Tianyuan Xie; reproduction in the archived code by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, while checking the NEV-AKE report of Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [NEV team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UZPNPPDYL5APZLO573LFHXX2ZLPVLZDE/), correction 6
Follow-up source: [GitHub issue #231](https://github.com/ngcc-dev/ngcc-harness/issues/231)

Pt2noise parses the random string as `s_0, …, s_{2kη−2}`, sets `s_{2kη−1} = M ⊕ (⊕_i s_i)`, and uses column j of the 2η × n bit array as the coins of coefficient `i·n/k + j` (§3.1 and Fig. 4, physical p. 14). The submitted `get_noisem_cbd*` write the KDF output to blocks 1 … 2kη−1 and the parity to block 0 (`sample.c:232–239`, and likewise in the other nine samplers). Decapsulation re-encrypts the decrypted message with `poly_get_noisem` (`owpke.c:137`; `:57` in the three `-c` sets) and compares (`cca.c:45–47`, `:88–90`). Decoding reads only the XOR of each column, so decryption succeeds and the comparison fails.

With the KDF replaced by a buffer copy, we traced every bit of every block to its coefficient. Read in the partial-NTT storage order (§5.1, physical p. 22), code block b lands where Fig. 4 puts `s_b`, with one fixed bit order inside a block for all blocks, so each coefficient still draws its 2η coins from one column and the parity position is the only difference in the placement of the blocks. A copy of `sample.c` with the KDF output first and the parity last agreed with itself in 100 of 100 round trips and with the submitted code in 0 of 100 in each direction, at all twelve sets. The NEV team's 2026-10-01 post thanks Yamin Liu and Tianyuan Xie for privately reporting inconsistencies between the specification and the implementation, and its list of corrections includes moving the Pt2noise parity block "to the final block, as specified"; the revised code was not evaluated, and this entry concerns the Round 1 archive. No security consequence follows.

Fix: In all ten samplers of every `sample.c`, write the KDF output first and the parity to the last block, then regenerate the KATs.

### Reproducing

```sh
sh kem-25/reproduce_pt2noise_parity.sh
NGCC_LONG=1 sh kem-25/reproduce_pt2noise_parity.sh
```

The script checks the ten samplers in the twelve reference trees, runs the layout probe, and links the submitted code with a parity-last copy. By default it runs NEV-C1-c, -R1, -D1 and -C3 with 20 round trips per pairing in about 10 seconds; `NGCC_LONG=1` runs all twelve sets with 100.

## kem-25-10: `hashkdf.c` discards `pseudohash` and `pseudoXOF` allocation failures, returning stale or previous session keys from `kem_enc`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 48 NEV trees (Reference, AVX2, AArch64 and NEON across all 12 parameter sets); shared-secret reuse in kem_enc affects the eight SEED_BYTES=32 and SEED_BYTES=64 sets (NEV-{C2-c,R2,D2,C2,C3-c,R3,D3,C3}), whereas the four SEED_BYTES=16 sets use allocation-free sm3hash for Hash2
Discovery: Moderate
Exploitation: Failing a fixed-size (20 to 3,138 B) allocation inside contest helper auxfunc.c during kem_enc lets the call return 0 with the previous caller's session key or uninitialized stack residue while honest decapsulation rejects (rc=1); no third party can compute the key from public data (matching kem-14-7 and kem-19-9)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; SEED_BYTES=16 allocation-free scope check and fresh-process/keygen controls by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #341](https://github.com/ngcc-dev/ngcc-harness/issues/341)

In `symmetrics/hashkdf.c:58–119` (identical modulo line endings across all 48 NEV trees), the `USE_ICCS` wrappers `kdf128`, `kdf256`, `kdf512`, `hash128`, `hash512` and `hash1024` are `void` functions that discard the integer status returned by the contest-supplied helpers `pseudoXOF` and `pseudohash`. In `symmetrics/auxfunc.c`, those helpers allocate fixed-size heap buffers in `hmac` (`:204`), `pseudohash_512` (`:229,246`), `pseudohash_1024` (`:358,375`) and `pseudoXOF` (`:486,493`), returning `MEMORY_ALLOCATION_FAILED` (`-2`) or `HASH_FAILED` (`-3`) without writing their output buffer if any allocation fails. `kem_cca_enc` (`cca.c:21–31`) declares uninitialized stack arrays `kr[2 * SEED_BYTES]` and `buf[2 * SEED_BYTES]`, calls `Hash(buf + SEED_BYTES, pk, KEM_CCA_PK_BYTES)` and `Hash2(kr, buf, 2 * SEED_BYTES)`, encrypts with `kr + SEED_BYTES`, copies `kr[0..SEED_BYTES-1]` into `ss`, and unconditionally returns `0`. `kem_cca_keygen` (`cca.c:12–19`) and `kem_cca_dec` (`cca.c:33–52`) likewise call `Hash` and `Hash2` without status checks, and `kat_test/KEM_AlgorithmInstance.c:42–67` forwards `kem_keygen`, `kem_enc` and `kem_dec` directly.

Across all 48 NEV trees, candidate-owned NEV library code performs zero dynamic allocations; every failing allocation sits inside the contest provisional helper `symmetrics/auxfunc.c` (with only `auxfunc.c`, contest `kat_test/drng.c`, and driver `kat_test/KAT_KEM.c` calling `malloc`/`calloc`) at fixed per-parameter sizes from 20 B (`Hash(seed)` in `SEED_BYTES=16` key generation) to 3,138 B (`Hash(pk)` HMAC `temp1` in `NEV-D3`). In `api.h`, `Hash2` maps to `hash512 -> pseudohash(512, ...)` for the four `SEED_BYTES=32` sets (`NEV-{C2-c,R2,D2,C2}`; `Hash2` allocations of 66 and 130 B) and to `hash1024 -> pseudohash(1024, ...)` for the four `SEED_BYTES=64` sets (`NEV-{C3-c,R3,D3,C3}`; `Hash2` allocations of 96, 130 and 194 B). By contrast, for the four `SEED_BYTES=16` sets (`NEV-{C1-c,R1,D1,C1}`), `Hash2` maps to `hash256 -> sm3hash(256, ...)`, which performs 0 heap allocations: even when `Hash(pk)` (`hash128 -> pseudoXOF`, 619–772 B and 47 B) fails in `kem_enc`, `Hash2` still hashes the fresh randomness in `buf[0..15]` into `kr`, so `NEV-{C1-c,R1,D1,C1}` do not reuse `ss` or leak stack residue on `Hash(pk)` OOM.

Built with the shipped Makefile flags (`-O3 -march=native -fomit-frame-pointer -std=c99`, plus `-Wno-incompatible-pointer-types -mavx2 ...` for AVX2) and `-Wl,--wrap=malloc` failing a single `auxfunc.c` `Hash2` allocation, all eight `SEED_BYTES=32` and `SEED_BYTES=64` Reference sets (`NEV-{C2-c,R2,D2,C2,C3-c,R3,D3,C3}`) and AVX2 `NEV-R2` produced identical results: following an honest encapsulation, a faulted `kem_enc` returned `rc_e=0` with the previous caller's exact session key (`reused=1`), honest `kem_dec` rejected the resulting ciphertext (`rc_d=1, dec_eq=0`), and spraying `0xA5` onto the stack before a faulted `kem_enc` yielded an all-`0xA5` shared secret (`a5=1`). In fresh processes without a prior encapsulation (`NEV-R2` and `NEV-R3`), faulted `kem_enc` returned distinct ASLR-dependent stack bytes (`rc_e=0, rc_d=1`), never a fixed or public-data-computable key. Failing `Hash2` inside `kem_dec` produced explicit rejection on `0/10` accepts (`rc_d=1` on every trial across all eight sets), and failing `auxfunc.c` allocations in `kem_keygen` produced distinct per-seed keys (`kg_same=0`, no fixed or public keys). On all four `SEED_BYTES=16` Reference sets (`NEV-{C1-c,R1,D1,C1}`), `Hash2` made zero heap allocations and failing `Hash(pk)` gave `rc_e=0, rc_d=1, reused=0, dec_eq=0, a5=0`. Unfaulted controls round-tripped cleanly with matching keys across all 12 Reference sets and AVX2 `NEV-R2`.

Because every failing allocation is a fixed-size buffer inside the contest provisional helper `auxfunc.c` (with zero candidate-owned dynamic allocations) and the stale key can only be known to a previous caller in the same process—never computed by a third party from public data—the finding is rated Low, matching `kem-14-7` and `kem-19-9`.

Fix: Propagate non-zero return codes from `pseudohash` and `pseudoXOF` through `symmetrics/hashkdf.c` (`kdf*`, `hash*`) into `cca.c`, `owpke.c`, `sample.c` and `cpa.c`; zeroize `kr` and `ss` on error and return a non-zero error code from `kem_keygen`, `kem_enc` and `kem_dec` (or replace the allocating `auxfunc.c` wrappers with allocation-free SM3 helpers).

### Reproducing

```sh
sh kem-25/reproduce_hashkdf_oom.sh
```

The witness checks `hashkdf.c`, `auxfunc.c`, `cca.c` and `KEM_AlgorithmInstance.c` across all 48 NEV trees, then builds Reference `NEV-R2` (`SEED_BYTES=32`), `NEV-R3` (`SEED_BYTES=64`) and `NEV-R1` (`SEED_BYTES=16` control) in a temporary directory with `-Wl,--wrap=malloc`. It verifies `rc_e=0`, `ss_eq_prev=1`, `0xA5` stack spray, fresh-process distinct stack keys and `rc_d=1` rejection on `NEV-R2`/`NEV-R3`, against unfaulted controls and `hash2_allocs=0, reused=0` on `NEV-R1`. It takes about 4 seconds.

## kem-25-11: `poly_tomsg()` centers at `floor(q/2)` and compares `< q` instead of Section 3.1's `(q+1)/2` and `< q-1`, flipping both decoding boundaries

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All forty-eight submitted NEV trees ({Reference,Optimized}_Implementation × {x86/AVX2, AArch64/NEON} × twelve parameter sets across q = 769, 1409, and 3329); sibling NEV-AKE is filed as kex-07-9
Discovery: Trivial
Exploitation: No mismatches were observed in 50 honest decryptions per build (0/1,200 across all 24 compiled x86 builds; any honest tail shift sits in the boundary region where the spec's own noise model places DFR at 2^-133..2^-301, without computing the exact real joint-distribution shift), but pack.c contradicts both Section 3.1 Noise2Pt and the code's own poly_add_vinv center (q+1)/2 on both decoding boundaries (0→1 and 1→0 on non-uniform 4-tuples), causing exact 0.3248% (q=769), 0.1774% (q=1409), and 0.0751% (q=3329) per-bit disagreement — i.e., 9.2%–81.1% disagreement on uniform/malformed ciphertexts in ow_pke_dec
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in kem-25/pseudocode.md; sibling identification across all 48 NEV trees including q=3329, upper-boundary 1→0 mismatch discovery and exact q^4 combinatorics); pattern originally reported on sibling NEV-AKE-C1 by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #377](https://github.com/ngcc-dev/ngcc-harness/issues/377)

In `kem-25-spec.pdf`, Section 3.1 defines `Noise2Pt(w)` (printed pp. 11–12 / physical pp. 14–15; Lemma 3, printed pp. 12–13 / physical pp. 15–16; Section 9.2.3 Masked `Noise2Pt`, printed p. 62 / physical p. 65) for `k = 4` by centering each coefficient at `(q+1)/2` modulo `±q`, `w̃_i = (w_i - (q+1)/2) mod± q`, accumulating `t_j = Σ_{i ≡ j mod n/4} |w̃_i|`, and outputting `1` iff `t_j < k(q-1)/4 = q - 1`. Every one of the 48 submitted NEV trees (`12` Reference, `12` AVX2, `12` AArch64 and `12` NEON across `q = 769`, `1409` and `3329`) uses `(PARAM_Q + 1) / 2` in `poly.c:poly_add_vinv` (Reference and AArch64 `poly.c:1209–1215`; AVX2 and NEON `poly.c:116–122`), confirming `(q+1)/2` is the `Pt2noise(1)` center. Yet all 48 trees carry the same `pack.c` boundary defect as sibling `kex-07-9`: the 12 Reference and 12 AArch64 `pack.c` files match `kex-07` Reference (`pack.c:362` centers at `PARAM_Q / 2 = (q-1)/2`; `:383` and `:410` subtract `PARAM_Q`), and the 12 AVX2 and 12 NEON `pack.c` files share `kex-07` AVX2's `poly_tomsg` (`pack.c:39,86` for `NTT_DIM == 64` at `q = 1409`; `:101,122–123` for `NTT_DIM == 128` at `q = 769` and `q = 3329`, differing only in the NEON header `#include "avx2_to_neon.h"`). This discrepancy was first noted qualitatively in `kem-25/pseudocode.md`.

Relative to `|(w - (q+1)/2) mod± q|`, `|caddq(w) - (q-1)/2|` shifts the per-coefficient distance by `-1` on `w ∈ [1, (q-1)/2]`, `0` on `w = 0`, and `+1` on `w ∈ [(q+1)/2, q-1]`, while the threshold shifts from `q - 1` to `q`. Both decoding boundaries flip across all three moduli. On uniform 4-tuples `(w, w, w, w)` with `w ∈ [0, q-1]`, `2/q` inputs flip `0→1` (`Spec = 0, Code = 1`) at `{(q-1)/4, (q+3)/4}` = `{192, 193}` (`q = 769`), `{352, 353}` (`q = 1409`), and `{832, 833}` (`q = 3329`, NEV-only `NEV-D1/D2/D3`), plus 2 negative pre-`caddq` values in `[-q, -1]` (`{-577, -576}`, `{-1057, -1056}`, `{-2497, -2496}`). On non-uniform 4-tuples, the upper boundary flips `1→0` (`Spec = 1, Code = 0`) at `((3q-3)/4, (3q-3)/4, (3q-3)/4, (3q+1)/4)` = `(576, 576, 576, 577)` (`q = 769`), `(1056, 1056, 1056, 1057)` (`q = 1409`), and `(2496, 2496, 2496, 2497)` (`q = 3329`: `t_spec = 3325 < 3328 → 1` vs `t_code = 3329 ≥ 3329 → 0`). Exact combinatorics over all `q^4` tuples give: for `q = 769` (`NEV-C1..C3-c`), `1,135,997,192 / 349,707,832,321 = 0.3248%`/bit (`0.2491%` `0→1`, `0.0757%` `1→0` → `34.06% / 56.52% / 81.10%` on `n = 512 / 1024 / 2048`); for `q = 1409` (`NEV-R1..R3`), `6,990,161,032 / 3,941,340,648,961 = 0.1774%`/bit (`0.1360%` `0→1`, `0.0414%` `1→0` → `20.33% / 36.52% / 59.70%`); and for `q = 3329` (`NEV-D1..D3`, NEV-only), `92,215,295,752 / 122,816,065,582,081 = 0.0751%`/bit (`70,702,819,208` = `0.0576%` `0→1`, `21,512,476,544` = `0.0175%` `1→0` → `9.17% / 17.49% / 31.93%`).

Reference and AVX2 matched bit-for-bit across all 24 compiled x86 NEV trees (`12` Reference + `12` AVX2), with `50/50` honest `ow_pke_dec` decryptions agreeing `100%` with Section 3.1 in every build. On 1,000 deterministic random canonical ciphertexts via `ow_pke_dec`, mismatches occurred in `332` (`C1`), `333` (`C1-c`), `557` (`C2`), `556` (`C2-c`), `813` (`C3`) and `820` (`C3-c`) for `q = 769`; `191 / 346 / 592` for `R1 / R2 / R3` (`q = 1409`); and `80 / 193 / 362` for `D1 / D2 / D3` (`q = 3329`), with both `0→1` and `1→0` bit flips in every build (in the representative witness: `NEV-C1` `332/1000` with `301` `0→1` and `91` `1→0`; `NEV-R1` `191/1000` with `150` `0→1` and `59` `1→0`; `NEV-D1` `80/1000` with `58` `0→1` and `25` `1→0`). In our 50 honest trials per build (`0/1,200` mismatches across all 24 compiled x86 builds), no honest-session disagreement was observed; shifting the four-term decoding threshold by at most `±4` out of `q - 1 ∈ {768, 1408, 3328}` affects only boundary noise tuples (where the specification's own noise model places honest failure rates at `2^-133..2^-301`, though we did not compute the exact joint-distribution tail shift). Patched Reference and AVX2 `pack.c` controls matched Section 3.1 with `0` diffs across all uniform, upper-boundary, `w = 0` wrap-around, honest, and random-ciphertext checks.

Fix: Center `flipabs` and AVX2/NEON `poly_tomsg` at `(PARAM_Q + 1) / 2` modulo `±q` (for example, `caddq(caddq(x) - 1) - PARAM_Q / 2` so `w = 0` wraps to `(q - 1) / 2` rather than `(q + 1) / 2`) and compare the four-term sum against `PARAM_Q - 1`, matching Section 3.1 and `poly_add_vinv`.

### Reproducing

```sh
sh kem-25/reproduce_poly_tomsg_boundary.sh
```

The witness verifies `pack.c` and `poly.c` across all 48 NEV trees (using `kem-25/Implementations/` directly), recomputes the exact `q^4` combinatorics for `q = 769`, `1409` and `3329`, and compiles submitted and patched Reference and AVX2 builds of `NEV-C1` (`q = 769`), `NEV-R1` (`q = 1409`) and `NEV-D1` (`q = 3329`) in a temporary directory. It confirms exact `2/q` positive and `2` negative uniform mismatches, the upper-boundary `1→0` witnesses `(576, 576, 576, 577)`, `(1056, 1056, 1056, 1057)` and `(2496, 2496, 2496, 2497)`, `50/50` honest control matches, 1,000-random-ciphertext `ow_pke_dec` mismatches with both `0→1` and `1→0` flips, and `0` diffs on the patched Section 3.1 controls. It takes about 4 seconds.
