<!-- synchronized report: sign-08/report.md -->
Candidate: DARTS
Family: Lattice-based
Archive: [DARTS.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/DARTS.zip) (SHA-256: `1846cfe63f0cef83e2e0ca21f5dcadce3c4b16da33713957be6d156e2a9e6e95`)

## sign-08-1: The implemented message representative caps forgery security at 256 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: DARTS-512 reference and optimized implementations and specification
Discovery: Trivial
Exploitation: Approximately 2^256 hash evaluations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

DARTS-512 claims 512-bit classical security and binds messages through the unsalted representative `mu = H1(pk, M)`. The submitted implementation emits only 64 bytes. A generic collision therefore costs about `2^256` evaluations and transfers a requested signature from one colliding message to the other.

The PDF names `H1` but does not define its output length. The concrete implementation ceiling is confirmed, while the missing length prevents classifying 64 bytes as a clean normative design parameter. This is an implementation security ceiling and a specification omission.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-08-1
```

The check verifies the DARTS-512 algorithm on physical PDF pages 4, 8, and 12–13 and traces its 64-byte `mu`.

## sign-08-2: The compression-consistency restart leaks an equivalent DARTS-128 signing key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: DARTS-128 as specified and implemented (Confirmed); DARTS-256 and DARTS-512 as specified and implemented, in the reference, AVX2, NEON and FIPS202 trees (Probable scope extension, leakage measured but no key recovered)
Discovery: Non-trivial
Exploitation: About 20–30 million public signatures at DARTS-128, followed by seconds of CPU work; an estimated 2^25–2^27 public signatures at DARTS-256 and DARTS-512 (not run)
Credit: Bing Shi <roadicing@gmail.com>; extension to DARTS-256 and DARTS-512 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-09-26
Original source: [Shi's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/62AUZI56IWGEN34OQTD6Z2U6APFMRYWC/) and [public proof of concept](https://github.com/roadicing/darts-key-recovery-attack/tree/5df01ac2b3e4b7a804fae5b3c5b4f8ad531cdaff)
Follow-up source: [Martin Feussner's independent DARTS-128 recovery](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/J7RWJSD6H5IBCXDBD2XSHKCKGARBT6TA/), [the DARTS team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3XGOCUUIBO5UJ5C4GQKIIWR3AHAQNI2X/), [version 2.0 announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6V6TNUOGT6DIGDGNEONV7PVACXWUONM4/), and [GitHub issue #181](https://github.com/ngcc-dev/ngcc-harness/issues/181)

Step 9 of Algorithm 7 accepts every signing attempt when the hidden branch bit is `b=1`, but for `b=0` accepts only when `Comp_d(omega) = Comp_d(omega+c alpha)`. Because `omega=A round(y)`, this asymmetric restart tilts the joint distribution of the published challenge and rounded response by a small key-dependent multiple of the sparse secret. Shi separates that impulse train from a smooth fixed bias, then enumerates the few uncertain coefficients and checks candidates with the exact public relation `e=(q+1)/2 beta-A s mod q`, requiring ternary `e`.

We replayed the pinned PoC's accumulators from 20,000,000 DARTS-128 signatures. The collector derives them only from decoded public signature fields. The full data estimated 19,983,582 samples, measured a `656.87`-sigma signal, and recovered all secret polynomials after 40,342 public-relation candidates. The recovered bytes before the independent signing seed matched the submitted secret-key control exactly. Setting that irrelevant seed to zero still produced a fresh-message signature accepted by the untouched submitted verifier; changing one message byte was rejected. This is therefore equivalent signing-key recovery and an EUF-CMA forgery, not merely a distinguisher.

Feussner independently reports full DARTS-128 recovery and fresh-message forgery from 17,000,000 signatures using negacyclic normal equations, ternary classification, and Kannan/BKZ completion. The DARTS team confirms that both attacks exploit the same omitted factor `2` in Step 9.

Extended on 2026-12-11: DARTS-256 and DARTS-512 run the same Step 9 (`sign.c:187–199`, identical in the reference, AVX2 and NEON trees and present in the six FIPS202 copies; every `poly_mul_1_b` yields `(1-b)c`), and the derivation of Eq. (6) (physical p. 12) states that only `b=0` attempts can fail it. With `(tau,d,q)` = (59, 9, 130817) and (115, 10, 260609), a `b=0` attempt restarts with probability `1-(1-2^d/q)^tau` = 0.207 and 0.364, which reproduces Table 2's `Mcomp` (p. 13). Instrumented reference signers restarted 452 of 2,364 and 570 of 1,653 `b=0` attempts and none of 2,462 and 1,632 `b=1` attempts. In two runs of 40,000 signatures per set, the decoded sum `T = sum z1*c(x^-1)` correlated with the secret `(s0,s1)` at r = −0.11 to −0.14 (Z = −4.2 to −5.5, 1,536 coefficients) and r = −0.13 (Z = −7.2 and −7.4, 3,072 coefficients). An unrelated key gave |Z| ≤ 2.4, and a `(1-2b)c` comparison gave |Z| ≤ 1.1. Rounding `T` coefficient by coefficient, without the bias separation or completion used above, would need about 2^26 signatures at either set to get every coefficient right with probability 1/2; the same estimator gives 2^24.9 at DARTS-128, where the recoveries above used 17–20 million. No DARTS-256 or DARTS-512 key was recovered.

### Proposed fixes

The [DARTS team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3XGOCUUIBO5UJ5C4GQKIIWR3AHAQNI2X/) proposes replacing the submitted `(1-b)c*alpha` comparison term by `(1-2b)c*alpha`. Its 2026-10-30 announcement says version 2.0 corrects Step 9 of Algorithm 7 and updates the corresponding implementation and test vectors. These proposals and reported changes are recorded without evaluating the revised candidate.

### Reproducing

```sh
make -C sign-08 exploit-key-recovery
```

The wrapper clones and verifies the pinned attack commit, builds its public-relation checker against this repository's archived DARTS-128 source, replays the published accumulators, and tests a fresh signature with the recovered key. It requires Git, a C compiler, and a Python interpreter with NumPy; set `NGCC_SAGE_PYTHON` when NumPy is available only in a Sage environment. The original 20-million-signature collection is not repeated.

```sh
sh sign-08/reproduce_restart_bias_all_sets.sh
NGCC_LONG=1 sh sign-08/reproduce_restart_bias_all_sets.sh
```

The second script counts Step 9 restarts by `b` in temporary instrumented copies of the three reference sets, 1,000 signatures each, with a `(1-2b)c` control, in about 80 seconds. `NGCC_LONG=1` adds the 40,000-signature correlation at DARTS-256 and DARTS-512 with unrelated-key and `(1-2b)c` controls (19 minutes on two cores); it does not attempt key recovery.

## sign-08-3: Reference and AVX2 DARTS expand different public matrices

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DARTS128, DARTS256 and DARTS512 reference versus AVX2 implementations; DARTS512 reference versus AVX2 in the FIPS202 additional implementation
Discovery: Moderate
Exploitation: Honest signatures from either implementation fail verification in the other; no forgery or key recovery follows
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; FIPS202 scope by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PHSEM2FMDUS6IKY4N3GQCIZLFJEWMIVK/)
Follow-up source: [DARTS version 2.0 announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6V6TNUOGT6DIGDGNEONV7PVACXWUONM4/); [GitHub issue #157](https://github.com/ngcc-dev/ngcc-harness/issues/157)

The reference `poly_uniform` initially squeezes nine blocks and retains leftovers using `% 16` (`poly.c:917–945`). AVX2 initially squeezes seven blocks, then uses `% Q_BITS` in its scalar path and a separate four-way refill path (`poly.c:1266–1355`). These differences are consistent with divergent `ExpandA` matrices: the first-record public keys in the submitted reference and AVX2 KATs share their seedA prefix and diverge immediately afterward at all three tiers. The forum reports mutual rejection of honest cross-implementation signatures at all three tiers, 4/4 seeds, while each build verifies its own signatures. Our certificate confirms the divergent source paths, not that runtime experiment. The specification does not fix the `PolyUniform` squeeze schedule, so this is an implementation interoperability finding, not a design or forgery claim.

The SHAKE-based additional implementation (`Additional_Implementation/DARTS_FIPS202`) has the same defect at DARTS512 only. Its reference `poly_uniform` squeezes 14 SHAKE128 blocks first and carries leftover bytes into each refill (`poly.c:925–953`). The AVX2 tree expands all four matrix polynomials through `poly_uniform_4x` (`polymat.c:18–42,55–79`), which squeezes 7 blocks and parses each refill block from bit 0 (`poly.c:1302–1356`). Key generation, signing and verification all re-expand A from the seed. Each tree verifies its own signatures and rejects every signature from the other, 0 of 20 in each direction, while DARTS128 and DARTS256 cross-verify. The submitted FIPS202 KAT follows the AVX2 schedule, so the reference verifier rejects all 100 records of `PQCsignKAT_6016.rsp`. A reference copy with the AVX2 schedule accepts both.

### Proposed fixes

The forum reports that changing AVX2's expansion read pattern restores reference-KAT verification. The DARTS team later announced that version 2.0 resolves consistency issues between the reference and optimized implementations, without identifying this ExpandA mismatch specifically. These proposals and reported changes are recorded without evaluating the revised candidate.

### Reproducing

```sh
python3 sign-08/reproduce_expanda_mismatch.py
sh sign-08/reproduce_fips202_expanda.sh
```

The second script builds the six FIPS202 trees with the Makefiles' flags and a fixed-stream `randombytes`, signs 20 fresh keys per tree and cross-verifies them. Controls are own-tree verification, flipped signatures, the DARTS128 and DARTS256 cross-checks and a reference copy with the AVX2 schedule; it also checks the submitted FIPS202 KAT when present. It needs an AVX2 CPU and takes about 30 seconds.

## sign-08-4: AVX2 DARTS-512 samples its signing secret from 256 seed bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: DARTS-512 AVX2 implementation, key generation and signing
Discovery: Moderate
Exploitation: At most 2^256 candidate secret samplings and public-key checks, far below the 512-bit claim; the full search was not run
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; key-search extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; signing-mask scope by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PHSEM2FMDUS6IKY4N3GQCIZLFJEWMIVK/)
Follow-up source: [GitHub issue #63](https://github.com/ngcc-dev/ngcc-harness/issues/63)

DARTS-512 specifies a 64-byte master seed (Table 2, physical p. 13; Algorithm 6, physical p. 8). Its AVX2 key generator creates a 64-byte `seed_s` and calls `polyveckl_ternary_p` for all secret polynomials (`sign.c:50–65`). That sampler calls `poly_ternary_p`, which invokes `stream256_init` (`poly.c:1368,1388`). The AVX2 wrapper absorbs only 32 seed bytes (`symmetric.h:63–65`), whereas the reference sampler absorbs all 64.

Consequently, the AVX2 signing polynomials have at most 2^256 possible seed-prefix sources. An attacker can enumerate them, apply the key-generation rejection test, and check the resulting public relation against `A0` in the public key (`sign.c:65–98`). A match supplies an equivalent signing secret; the independent signing-randomness key `K` can be chosen afresh. This is a concrete below-target search bound, not a practical completed search.

Signing uses the same wrapper. It derives a 64-byte `seedbuf` from the 64-byte `K` and μ (`sign.c:159–160`; Algorithm 7, physical p. 9). The hyperball sampler draws four of the five mask polynomials with a four-way SHAKE256 that absorbs all 64 bytes (`polyfix.c:456–460`, `samplerx4.c:786`). The fifth, `y2[1]`, comes from `sample_gauss_N` through `stream256_init` (`polyfix.c:461`, `sampler.c:366`). Its Gaussian samples and sign bits therefore depend on `seedbuf[0..31]` only; the other 32 bytes reach it only through the common radius. This second 256-bit sampler gives no bound below the key search, and no attack through the masks is claimed. At run time, changing seed bytes 32–63 left the output of all 5 secret-polynomial calls in key generation unchanged, and also all 18 `y2[1]` calls in four signatures. Every such call in the reference changed. The DARTS128 and DARTS256 AVX2 trees truncate the same way, but their specified seed length is 32 bytes. Their keys therefore keep the entropy of their level, and so does `y2[1]` at DARTS256.

### Reproducing

```sh
python3 sign-08/reproduce_secret_seed_width.py
sh sign-08/reproduce_seed_width_runtime.sh
```

The certificate checks local submitted source files when present. With `--archive DARTS.zip`, or when local files are absent, it verifies the official archive's SHA-256 before checking the same source call chain. It does not enumerate the 2^256 prefixes. The runtime script intercepts both samplers during `sig_keygen` and `sig_sign` in the three AVX2 and three reference trees, and repeats each call with the upper seed half changed; four signatures per tree must verify. It takes about 10 seconds.

## sign-08-5: The sign byte of one attempt is reused as mask sign bits of the next

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: DARTS128, DARTS256 and DARTS512 reference and NEON implementations (NEON by source) and AVX2 DARTS512; AVX2 DARTS128 did not show it
Discovery: Non-trivial
Exploitation: After a rejected attempt the mask is not uniform, and accepted signatures carry a measurable public bias in two response coefficients; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to the NEON tree by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-15
Follow-up source: [GitHub issue #201](https://github.com/ngcc-dev/ngcc-harness/issues/201)

`expandY` should return a mask and two independent bits `(b, b′)` (Algorithm 7, line 5, p. 9). `polyfixveclk_sample_hyperball` samples the mask polynomials with nonces `ni++`, then derives the byte holding `b` and `b′` from `seed ‖ ni` with the next, unused nonce, and returns `ni` without advancing it (`polyfix.c:256–261,288–299`). When the attempt is rejected, `sign.c:169` calls the function again with that counter, and the first Gaussian stream of the new mask starts from the same `seed ‖ ni`. Its first output byte, which was the previous attempt's `(b, b′)` byte, now supplies the sign bits of coefficients 0–7 of the first mask polynomial.

With the archived reference DARTS128, the sign of each of those eight mask coefficients equalled the corresponding bit of the previous attempt's byte in 200 of 200 trials. The rejection decision depends on `b` and `b′`, so the reuse survives into accepted signatures: over 40,000 verified signatures, response coefficient 1 of the first polynomial was negative 41.4% of the time and coefficient 0 48.5%, against 49.6–50.5% for coefficients 2–15.

The mask is therefore not uniform on the hyperball after the first attempt, and the security argument's rejection-sampling step does not apply as written. Whether the bias depends on the key was not examined and no recovery was attempted.

Extended on 2026-12-12: the NEON tree (`Optimized_Implementation/DARTS_neon/DARTS{128,256,512}`) builds the reference `sign.c`, `sample_gauss_N` and SM3 XOF code and the same `polyfixveclk_sample_hyperball`, with the cited lines at the same numbers. A retry therefore reuses the previous attempt's (b, b′) byte as mask sign bits there too. This was compared by source; the NEON tree was not built.

### Reproducing

```sh
d=sign-08/Implementations/Reference_Implementation/DARTS128
sed -n '256,261p' "$d/polyfix.c"; sed -n '288,299p' "$d/polyfix.c"; sed -n '169p' "$d/sign.c"
sh sign-08/reproduce_sign_byte_neon.sh
```

This is a source witness: the nonce use, the derivation of the sign byte from the unconsumed nonce, and the retry call. The match rates and signature frequencies came from a driver against the archived code and are not part of the witness. The script compares the NEON `sign.c`, `sample_gauss_N`, SM3 XOF and `polyfixveclk_sample_hyperball` with the reference text at all three sets.

## sign-08-6: Low-bits decoding accepts noncanonical fields, giving byte-distinct valid signatures

Severity: High
Status: Confirmed
Layer: Implementation
Affected: DARTS128 and DARTS256; DARTS512 packs low bits with a byte map and is not affected
Discovery: Moderate
Exploitation: Adding a constant to an eligible packed field of a valid signature gives a different byte string that verifies for the same message; no signing key or new message is involved
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
The signature packs the low bits of the response in blocks of eight base-17 digits. `poly_unpack_lowbits` reads each fixed-width field, peels off eight digits and discards the remaining quotient without checking that it is zero (`poly.c:746–790` for DARTS128; the DARTS256 branch follows). The field is wider than eight base-17 digits need, so a field value `v` and `v + 17^8` decode to the same digits whenever the sum still fits.

On one honest DARTS128 signature, 45 of the 128 blocks were eligible, and adding 17^8 to any one of them gave a byte-distinct signature that the submitted verifier accepted for the same message. A changed message was rejected. The specification adds a strong-unforgeability property (§3.3.3), which a second valid encoding of the same signature contradicts.

### Reproducing

```sh
sed -n '746,790p' sign-08/Implementations/Reference_Implementation/DARTS128/poly.c
```

This is a source witness: the decoder has no range check on the discarded quotient. The accepted aliases were observed with a driver against the archived code and are not part of the witness.

## sign-08-7: A 32-bit sum wraps and disables the key-generation norm check at DARTS256 and DARTS512

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: DARTS256 and DARTS512 in all fifteen trees by source (the witness runs the reference); DARTS128 values stay below 2^31
Discovery: Moderate
Exploitation: Key generation returns keys that the specification rejects (24 of 100 at DARTS256 and 62 of 100 at DARTS512 in the run); the bound on ‖cs‖ that the check guarantees no longer holds for them; no signature leakage shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; key-generation consequence by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RNPHVDLQBPYLSORO3BAL44W4ZCTBINKQ/)
Follow-up source: [DARTS team's 2026-11-22 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBVT46XZ2ZQ2XVNR4UQJGRNQTAZ2Z5H7/)

Key generation resamples the secret until `N(s) ≤ γ²n` (Algorithm 6 line 6, physical p. 8); the specification states that only then is `‖cs‖ ≤ γ√τ` guaranteed for every challenge, and sets γ so that about half of all secrets are rejected. `polyveckl_sqsing_value` returns an `int64_t` but accumulates the sum in `int32_t res` (`polyvec.c:652`), and `sign.c:70` compares the result with the bound. At DARTS256 and DARTS512 the true value often exceeds 2^31, the sum wraps, and the wrapped value passes the test.

For 100 reference keys per set, N(s) recomputed from the unpacked secret in 64-bit arithmetic exceeded the bound for 24 keys at DARTS256 and 62 at DARTS512, while the code's value was below the bound for every key; at DARTS128 no key exceeded it. The results are the same with GCC at `-O0` and `-O3` and with Clang at `-O2`. The sum should be kept in 64 bits.

### Proposed fixes

In a [2026-11-22 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBVT46XZ2ZQ2XVNR4UQJGRNQTAZ2Z5H7/) to the original post, the DARTS team says the reported issues are addressed in the reference and AVX2 implementations published at `github.com/MathEternal/DARTS-NGCC`, with the documentation under revision. This records the response; the revised code was not evaluated.

### Reproducing

```sh
sh sign-08/reproduce_pk_reads.sh
```

The witness unpacks each generated secret key and recomputes N(s) with 64-bit integers.

## sign-08-8: Verification ignores the public-key length, and AVX2 verification reads past a correctly sized key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All nine `sig_verify` wrappers for the length; the six AVX2 trees for the over-read
Discovery: Trivial
Exploitation: Out-of-bounds read of a caller-supplied short public key, and in AVX2 builds a 14- or 15-byte read past every exactly sized public key, which faults when the key ends at a page boundary; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RNPHVDLQBPYLSORO3BAL44W4ZCTBINKQ/)
Follow-up source: [DARTS team's 2026-11-22 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBVT46XZ2ZQ2XVNR4UQJGRNQTAZ2Z5H7/)

`sig_verify` discards `pk_len_bytes`, and `unpack_pk` reads the fixed-size key: a valid public key in a heap buffer one byte short, declared at that length, is read past its end (`packing.c:46`) under AddressSanitizer at all three sets, while the full-length buffer is clean. Separately, the AVX2 `poly_q_unpack` loads 32 bytes for every 17 (DARTS128 and DARTS256) or 18 (DARTS512) it consumes, so AVX2 verification reads 15 or 14 bytes past an exactly sized public key. Built with the candidate's flags, verification faults when the key ends at an inaccessible page and succeeds with that much slack or a readable page.

### Proposed fixes

In a [2026-11-22 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JBVT46XZ2ZQ2XVNR4UQJGRNQTAZ2Z5H7/) to the original post, the DARTS team says the reported issues are addressed in the reference and AVX2 implementations published at `github.com/MathEternal/DARTS-NGCC`, with the documentation under revision. This records the response; the revised code was not evaluated.

### Reproducing

```sh
sh sign-08/reproduce_pk_reads.sh
```

## sign-08-9: The Gaussian table stores interval masses, so DARTS masks are not uniform on the hyperball

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: DARTS128, DARTS256 and DARTS512 in every submitted tree (one table in all 15 `sampler.c` and 6 `samplerx4.c` copies); measured on reference DARTS128
Discovery: Moderate
Exploitation: Honest signatures are publicly distinguishable from the specified signature law; no key-dependent statistic or key recovery is demonstrated for DARTS
Credit: Jipeng Zhang, Jinan Jiang, Xiapu Luo and Jiaheng Zhang (the interval–point mismatch, in HAETAE); DARTS mapping and measurements by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-02
Original source: [Zhang, Jiang, Luo and Zhang, passive key recovery from HAETAE, ePrint 2026/3100](https://eprint.iacr.org/2026/3100)

`expandY` must return a mask uniform on the hyperball (physical p. 5). The implementation normalizes discrete Gaussian samples (`polyfix.c:243–286`). Each sample takes an integer part `k` from a 64-entry, 16-bit cumulative table, appends uniform low bits, and accepts with probability `exp(-((k+r)^2 - k^2)/512)`, the point-mass ratio for σ = 16 (`sampler.c:236–300`). That test is correct only if the table holds the point masses `ρ(k)`. The table holds interval masses instead: it fits a half-Gaussian's masses on `[k, k+1)` at σ = 16.0008 within 1.33 units of 2^-16, while the best point-mass fit misses by 86.6. Each coordinate is therefore 0.0074 in statistical distance from the intended half-Gaussian, and the distortion depends on coordinate magnitudes, so normalization does not remove it.

The paper finds the same construction in HAETAE 1.1.2 (p. 8) and recovers complete HAETAE signing keys from about 2^40 honest signatures (Table 2, p. 18). Its estimator needs a secret coordinate equal to the constant 1 and a response coordinate that carries no key (pp. 3–4, 7). DARTS has neither: `s0` is a ternary secret that must be invertible (Algorithm 6, p. 8; `sign.c:65–72`), and every block of `z = y + (-1)^b*c*s` carries the key (`sign.c:201–219`). The published recovery therefore does not transfer as written. The paper's second mechanism, a commitment quantizer that does not commute with negation, does not apply: `Comp_d` commutes with negation on every residue at all three sets.

For a law uniform on a ball, the angle θ of any two coordinates is uniform, so `E[cos 4θ] = 0`. Over 42,000 reference DARTS128 masks the archived table gives +0.00329 (z = 26.4), against +0.00324 predicted from the table. The same build with a point-mass table at the same precision gives −0.00001. On the public `z1` of 14,000 verified signatures the values are +0.00347 (z = 13.1) and −0.00005.

The code therefore does not sample the specified mask law, the deviation reaches published signatures, and the security argument's simulation of accepted responses does not apply as written. The statistic does not depend on the key. No key-dependent statistic was found and no recovery was attempted, so this is rated Medium.

### Reproducing

```sh
sh sign-08/reproduce_hyperball_table.sh
```

The script checks the table in all 21 copies and its fit, then builds reference DARTS128 with the archived table and with the point-mass control, and measures masks and signatures (about 30 s on 14 cores). It does not test for key dependence.

## sign-08-10: The verifier's norm test cannot fail, so it accepts signatures longer than B''

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DARTS128, DARTS256 and DARTS512 in all 15 submitted trees by source; acceptance measured on the three reference sets
Discovery: Moderate
Exploitation: A holder of the signing key can issue signatures that the submitted verifier accepts and Algorithm 8 rejects; no forgery without the key is shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance; key-holder signatures by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 10

Algorithm 8 accepts only if ‖z̃‖ < B'' (step 12, physical p. 9), with B'' = 7500, 23000 and 80000 (Table 2, p. 13). `crypto_sign_verify` rejects when `sqnorm2 + polyveck_sqnorm2(&z2) >= B11SQ * LN * LN` (`sign.c:355`; line 380 in the FIPS202 trees). The threshold carries the signer's fixed-point factor LN² = 2^28. But z1 is an integer recomposed without reduction or centring (`poly.c:97`), and z2 is a difference of residues, so every coefficient is below 2q in magnitude. The left side is therefore at most (k+l)n(2q)² = 1.05·10^14, 1.75·10^14 and 1.39·10^15, against thresholds of 1.51·10^16, 1.42·10^17 and 1.72·10^18. The test cannot fail for any signature that decodes.

What still bounds z is the decoder. The rANS alphabets limit each coefficient (|z̃1| ≤ 703 at DARTS128), and both streams must fit in 471, 863 or 2649 bytes, which honest signatures nearly fill. With the signing key, a copy of the submitted signer that uses a sparse mask with large spikes produced signatures with ‖z̃‖ = 1.04, 1.01 and 1.07 B'' (centred, as in Algorithm 8). The unmodified verifier accepted them; honest signatures measured 0.81–0.93 B''. A forgery without the key still needs a short vector under these constraints, and none was attempted.

Fix: centre z1 and z2, and compare the sum with B11SQ without the LN² factor.

### Reproducing

```sh
sh sign-08/reproduce_verify_norm.sh
```

The script checks the test line in all 15 `sign.c` files and the recomposition in the reference `poly.c`. For each reference set it prints the bound against the threshold. It then checks three honest and three key-holder signatures with the unmodified verifier, recomputing ‖z̃‖ with centred coefficients; a changed message must be rejected. It takes about 15 seconds.

## sign-08-11: A failed allocation in the SM3 XOF wrappers makes one signature reveal the signing key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: DARTS128, DARTS256 and DARTS512 in the nine SM3 trees (reference and AVX2 run, NEON by source); the FIPS202 trees use SHAKE and do not allocate
Discovery: Moderate
Exploitation: If DARTS's own fixed 96- or 128-byte allocation fails during signing, the call returns a valid signature from which anyone with the public key recovers the signing key; no way to force that failure is shown; a failed fixed-size allocation in the verifier's challenge recomputation makes a signature carrying a public constant challenge verify for any message
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; message-digest path and AVX2 runs by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to the verifier's challenge by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #126](https://github.com/ngcc-dev/ngcc-harness/issues/126)
Follow-up source: [GitHub issue #202](https://github.com/ngcc-dev/ngcc-harness/issues/202)

Signing derives µ = H1(pk, M) and the mask seed H1(K, µ) (Algorithm 7, steps 2–3, physical p. 9) with `sm3_xof_absorb_twice` (`sign.c:157–160`). This `void` wrapper copies its inputs into `malloc(in1len + in2len)` (`symmetric.c:19`); if that fails it zeroes the state and returns (`:20–23`), and it discards the `pseudohash` status (`:28`), as the other wrappers discard theirs. The zeroed state squeezes a public constant, and signing and key generation still return 0 (`sign.c:270`, `:100`).

When the 96-byte (DARTS512: 128-byte) copy of K ‖ µ fails, the masks (y, b) come from that constant. The signature gives ⌊z1⌉ = ⌊y1⌉ + (−1)^b·c·(s0, s1) exactly, so (s0, s1) follows by solving along the public attempt sequence, and e from A·s ≡ (q+1)/2·α (Eq. (1), p. 8). From one such signature and the public key, the witness recovered the key in the reference and AVX2 trees at all three levels, and the rebuilt key signed a fresh message that the public key accepted. Ordinary signatures give no solution.

Two more paths fail open. A failed allocation inside `pseudohash` during key generation (`auxfunc.c:229–233`) gives one key pair for every seed. A failed message-sized `malloc(|pk| + |m|)` makes µ the constant for every message: under `RLIMIT_AS`, a signer returned a signature on a 200 MiB message that a verifier under the same limit accepted for a different 240 MiB message. The key-recovery allocation is DARTS's own fixed-size buffer; the attacker cannot choose when it fails, but one such signature exposes the long-term key.

Extended on 2026-12-12: the verifier's challenge recomputation fails open as well. `crypto_sign_verify` recomputes c1 from Pack(w̃1) and µ̃ with `poly_challenge` (`sign.c:341`; Algorithm 8 step 7, physical p. 9), which absorbs both through `sm3_xof_absorb_twice` (reference `poly.c:872`, AVX2 `:1224`, NEON `:984`). When that wrapper's 704-, 1,216- or 2,624-byte copy fails, the zeroed state squeezes one challenge c* for every input. We set the challenge bitmap of a signature made under an unrelated key to c*. With the copy failed, the unmodified verifier accepted it under the victim's public key for two messages, and under another public key, in the reference and AVX2 trees at all three levels. Without the failure it was rejected, and under the failure an honest signature and c* with one coefficient moved were rejected. The allocation is DARTS's own but fixed-size, and the forgery works only in that verification.

Fix: Return a status from the wrappers, check it in key generation, signing, verification and `poly_challenge`, and absorb K ‖ µ and highbits ‖ µ without allocating.

### Reproducing

```sh
sh sign-08/reproduce_xof_alloc_failure.sh
sh sign-08/reproduce_verify_challenge_fault.sh
```

The script checks the wrapper in the nine SM3 trees, then builds each reference and AVX2 set with `malloc` wrapped and fails, per check, the K ‖ µ copy, the first key-generation allocation, or the digest copy in a signer and a verifier, each with an unfaulted control. It takes about 75 seconds.

The second script fails the challenge copy in one verification per set, reference and AVX2, with three controls; about 15 seconds.
