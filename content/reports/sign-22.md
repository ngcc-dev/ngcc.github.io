<!-- synchronized report: sign-22/report.md -->
Candidate: Rhyme
Family: Lattice-based
Archive: [Rhyme.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Rhyme.zip) (SHA-256: `7b509d21c6674bc23751b8743cb7c2a4a07ee295fafe04e2fa95c0613160bdfd`)

## sign-22-1: The implemented message representative caps forgery security at 256 bits

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SHAKE-384/-512 and Rhyme-SM3-384/-512 reference and optimized implementations; specification leaves the hash length undefined
Discovery: Trivial
Exploitation: Approximately 2^256 hash evaluations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

Rhyme uses the unsalted message binding `mu = H_gen(pk, M)`. The SHAKE and SM3 implementations for the 384- and 512-bit sets all fix `mu` at 64 bytes, enabling a generic collision-and-signature-transfer attack in about `2^256` evaluations, below each set's claim.

The PDF specifies the construction but never defines the output length of `H_gen`. The implementation ceiling is confirmed, but the omission prevents calling the 64-byte length a clean normative parameter.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-22-1
```

The `sign-22-1` check verifies the normative message-binding algorithm on
physical PDF pages 29–32 and 50–51 and the source digest constant.

## sign-22-2: The implementation expands the complete key pair from a 256-bit root

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SHAKE-384/-512 and Rhyme-SM3-384/-512 reference and optimized implementations; specification leaves the root length undefined
Discovery: Trivial
Exploitation: Approximately 2^256 key-generation trials
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The affected Rhyme-384 and Rhyme-512 implementations expand each entire key pair from one 32-byte root. The generated public-key support is therefore at most `2^256`; generic root enumeration and public-key matching recovers the corresponding signing key.

The normative algorithm denotes the root length by `rho_0` but never assigns `rho_0` in its parameter table. This is both an implementation security ceiling and a specification omission.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-22-2
```

The `sign-22-2` check verifies the normative KeyGen algorithm on physical PDF
pages 29 and 50–51 and the source root constant.

## sign-22-3: Rhyme-SM3 omits the specified doubled-width parity mask

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized Rhyme-SM3-128, -256, -384, and -512; the SHAKE implementations are controls
Discovery: Moderate
Exploitation: Valid signatures give noisy linear equations in the secret parity; key recovery or forgery not demonstrated
Credit: Yijian Liu, with AI assistance
Date: 2026-09-28
Original source: [Liu's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/32MEEUHEHAW2TQD74RYHELHXNBUJKU5I/)

Algorithm 6 samples `X'` from `D_Z,sigma` but requires the independent masking noise `e_bottom` to come from `D_Z,2sigma`. Theorem 4.3 says that the doubled width is essential to make its parity statistically close to uniform and uses an identical `D_Z,2sigma` sample in the simulator. Every submitted SM3 signer instead calls the ordinary `SampleGauss` for both values (`src/sign.c:333–334`); that function always uses the `rhyme_cdt_g` table (`src/sampler.c:175–181`). Both the reference and optimized trees are affected. The SHAKE trees contain the missing separate `SampleGaussE`/`rhyme_cdt_e` path and provide a direct control.

Reducing a valid signature modulo two removes the `2 B' X'` term. The rejection sampler's offset has the challenge's parity, so the remaining public relation is

`z_bottom mod 2 = s_tail * c + e_bottom mod 2`.

Exact evaluation of the submitted CDT gives `E[(-1)^e]` equal to `6.3322e-4`, `4.8828e-4`, `4.1941e-4`, and `3.7652e-4` for the four SM3 levels. Thus signatures carry secret-dependent noisy parity equations, and Theorem 4.3's parity-masking argument and stated `2sigma` condition—and the later bounds that invoke them—do not apply to the submitted SM3 implementations. This report does not claim an efficient decoder for those equations, a signing-key recovery, or a forgery; that boundary keeps the finding at Medium.

Use the specified doubled-width sampler/table for `e_bottom`, retaining the already distinct nonce/domain used by the SM3 signer, and re-evaluate the complete transcript distribution. The submitted SHAKE implementation provides a working model for the separate sampler.

### Reproducing

```sh
python3 sign-22/reproduce_sm3_parity_bias.py
```

The script checks both implementation trees, confirms the SHAKE control, and computes the four exact CDT parity biases.

An optional accepted-transcript experiment generates and verifies 25,000 deterministic Rhyme-SM3-128 signatures, then scores the predicted parity relation over 25.6 million bottom-response coefficients:

```sh
sh sign-22/reproduce_sm3_parity_runtime.sh
```

The checked run measured bias `7.025e-4`, versus the exact raw-CDT value `6.3322e-4`; a zero-vector wrong predictor measured `-1.028125e-4`. It takes about two minutes on this host.

## sign-22-4: An undersized rejection envelope permits practical secret-tail recovery and forgery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: A deterministic Rhyme-SHAKE completion at all four levels (128, 256, 384 and 512) using the specification's stated closed-form boundary and a central-first fixed order; the submitted SHAKE signers are excluded, and Rhyme-SM3 completions were not run
Discovery: Hard
Exploitation: At most 40,000 (Rhyme-SHAKE-128), 100,000 (-256 and -384) or 120,000 (-512) chosen-message signatures, followed by seconds of regression
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance; extension to Rhyme-SHAKE-256, -384 and -512 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; recovery and forgery at those levels by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-01
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3FOEXR4RO5COXIJ7RQZH2GSXCTAH7V3R/) and [pinned public analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/83360df0c060f54c327754a7baa3d7be10acfeeb/Rhyme)
Follow-up source: [GitHub issue #183](https://github.com/ngcc-dev/ngcc-harness/issues/183)

Appendix A (physical pp. 63–64) first states the correct cumulative-envelope condition for Rhyme's sequential rejection sampler, but then derives a boundary expression and expressly calls that closed form a valid upper bound. It is not: for Rhyme-128 the formula gives about `10^-5`, while the preceding condition needs about `1.002`. Algorithm 3 also requires a fixed enumeration order without defining it. Using that specification-sanctioned closed form with a deterministic central-first order makes the sampler strongly order-dependent: the sampled offset is usually close to the negative public challenge, so each signature exposes a noisy linear equation in the four-polynomial secret tail.

Negacyclic least-squares regression recovers all 1,024 tail coefficients from at most 40,000 chosen-message signatures. The recovered public relation then gives a zero-commitment signature on a fresh message, accepted by the pristine submitted verifier. Our deterministic replay used a fixed key tag and preset checkpoints: all 50,000 generated signatures passed the pristine verifier and decoder, exact recovery held at the preset 30,000-signature checkpoint, the fresh-message forgery was accepted, and wrong-message, perturbed-tail, and wrong-key controls were rejected. The attack harness patches `encoding.c` in its scratch signer to restart the roughly 10% of signing attempts whose encodings do not fit; the verifier used for the forgery remains pristine.

This is a break of a deterministic implementation permitted by one of the submitted specification's conflicting prescriptions, not of the pristine submitted signer. Critical severity rests on the specification explicitly presenting the vulnerable closed form as a valid upper bound; the earlier cumulative condition points to the safe choice instead. The submitted SHAKE source uses ascending arrays and `M = 1.002214572...`, which satisfies the required envelope for its operational CDT distribution; the same-key safe-envelope control does not recover the tail or forge.

Extended on 2026-12-11: the closed form is undersized at every level. Evaluated on the shipped tables (`include/params_tables.h`, standard-deviation convention), it is at most 9.4e-6, 2.0e-6, 2.4e-6 and 2.6e-6 at Rhyme-SHAKE-128, -256, -384 and -512, while the cumulative condition needs 1.00194, 1.00103, 1.00102 and 1.00053; the shipped `RHYME_M_Q60` values (1.00221, 1.00113, 1.00112 and 1.00057) meet it. With that M and a central-first order, `Sample_Z` accepts the first in-range candidate (`src/sampler.c:371–389`), so `v=-c` and `z_bottom = y_bottom - s_tail*c` (`src/sign.c:381–396`). In scratch signers with only these changes and the same encoder restarts, least squares on the public challenge and `z_bottom` recovered all 2,048, 3,072 and 4,096 tail coefficients from 100,000, 100,000 and 120,000 chosen-message signatures. Each recovered tail satisfies the public relation `b = A*s_gen + e_gen (mod q)`, so `z1 = c`, `z_bottom = s_tail*c` gives a zero commitment; at each level such a signature on a fresh message was accepted by the untouched verifier, and a changed message was rejected. The same keys signing with the shipped sampler gave no recovery. Rhyme-SM3 shares Appendix A, and its tables give a closed form of at most 8.9e-6 against 1.0005–1.0020; no SM3 completion was run.

### Proposed fixes

The cited analysis proposes replacing the boundary expression by the exact cumulative-ratio maximum or a proved upper bound, testing the resulting cumulative mass, and specifying a canonical enumeration order and one Gaussian convention. This section records those proposals without evaluating them.

### Reproducing

```sh
sh sign-22/reproduce_order_dependent_forgery.sh
```

The default replay checks the envelope calculation, the frozen public evidence, the recovered public relation, the accepted forgery, and three negative controls. Set `FULL=1` to generate 50,000 chosen-message signatures and repeat the complete recovery; NumPy is required and the regression uses about 2.5 GiB of memory.

```sh
sh sign-22/reproduce_closed_form_all_levels.sh
NGCC_LONG=1 sh sign-22/reproduce_closed_form_all_levels.sh
```

This script needs no network access. It evaluates the closed form and the cumulative condition from the shipped tables at all four levels, builds the closed-form signer and a shipped-envelope control for the same key, recovers the tail from 40,000 Rhyme-SHAKE-128 signatures and checks the forgery and a changed message with the untouched verifier, in about 80 seconds. `NGCC_LONG=1` repeats the recovery at -256, -384 and -512 with 100,000, 100,000 and 160,000 signatures (33 minutes on two cores).

## sign-22-5: Valid-bound responses overrun the Rhyme-SHAKE encoder table, so honest signatures fail or crash the signer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SHAKE-128, -256, -384 and -512 signing, reference and optimized implementations; Rhyme-SM3 is not affected
Discovery: Moderate
Exploitation: Between 3.5% and 19% of honest signatures per level fail verification or crash the signer, depending on the build's memory layout; anyone who requests signatures can stop a signing process; no forgery or secret disclosure
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; all-level scope and honest-failure measurements by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/J3PZL7SVYFLYJZ75Q5S5Y3ALIC65E5GZ/)
Follow-up source: [GitHub issue #62](https://github.com/ngcc-dev/ngcc-harness/issues/62)

For the escape-less `z1` row, `encode_z` indexes `es1[(v + B0) >> RANS_L1]` without checking the index (`src/encoding.c:138–142`). Signing bounds only |z1| ≤ B0 (`src/sign.c:398–399`), and verification accepts the same range (`:495`). The table has `RANS_NZ1` entries (`encoding.c:28`), fewer than the `((2·B0) >> RANS_L1) + 1` needed at every Rhyme-SHAKE level (`include/params_tables.h`, `include/rans_freqs.h`):

| Level | B0 | Entries | Needed | Coefficients past the table |
|---|---:|---:|---:|---|
| Rhyme-SHAKE-128 | 388 | 96 | 98 | 380 and above |
| Rhyme-SHAKE-256 | 598 | 146 | 150 | 570 and above |
| Rhyme-SHAKE-384 | 605 | 150 | 152 | 595 and above |
| Rhyme-SHAKE-512 (RANS_L1 = 4) | 916 | 113 | 115 | 892 and above |

These coefficients are encoded with whatever follows `es1`. Rhyme-SM3 shares the tables, but its B0 values (382, 582, 599 and 903) fit exactly.

That memory decides the outcome. A neighbouring entry with nonzero `x_max` yields a well-formed step for the wrong frequency, and the verifier rejects the signature. A zero `x_max` makes the renormalisation loop in `RansEncPutSymbol` endless (`include/rans_byte.h:267–274`; `RansAssert` is empty). The loop writes backwards from the start of the heap buffer `rtmp` (`encoding.c:102`) until the process faults. AddressSanitizer reports the read past `es1`, then the heap write, then the fault.

With the Makefile flags (GCC 15, `-O3`), one key per level and 200 honest signatures, 10, 38, 8 and 18 signatures failed in the reference trees and 14, 38, 7 and 22 in the optimized trees. Whether the failures were rejections or crashes depended on the driver binary. A copy of `encoding.c` that only counts past-table indices showed that exactly the failing signatures had one. Rhyme-SM3 completed 200 of 200 in all eight trees. A rejected signature carries the same accepted response that a valid one would, so the demonstrated effect is on availability.

Fix: Regenerate `rans_freq_z1` with `((2·B0) >> RANS_L1) + 1` entries at each Rhyme-SHAKE level, and reject larger indices in `encode_z`.

### Reproducing

```sh
sh sign-22/reproduce_encoder_bound.sh
sh sign-22/reproduce_honest_encoder_failures.sh
```

The first script builds the encoder with AddressSanitizer and tests the boundary coefficient and a control. The second checks the table arithmetic for both families and runs 100 honest signatures per Rhyme-SHAKE level beside the counting copy, with Rhyme-SM3-128 and -512 as controls. It takes about 80 seconds; `NGCC_LONG=1` runs both trees and all eight Rhyme-SM3 sets with 200 signatures.

## sign-22-6: Long messages share an all-zero representative in Rhyme-SM3

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SM3-128, -256, -384 and -512 reference and optimized implementations
Discovery: Trivial
Exploitation: One signature on a message longer than the XOF input limit verifies for a different long message without further signing queries
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

Rhyme hashes `pk || M` to form its message representative (`src/sign.c:311–314,508–511`). Its SM3 XOF instead holds at most 8,192 input bytes; exceeding that limit sets an overflow flag and makes every subsequent squeeze return zero (`sm3_xof.c:42–48,115–119`). Thus every message with `|pk|+|M| > 8192` has the same representative under a fixed key. The same source behavior appears in all four SM3 levels and both submitted implementation families.

An independently rebuilt reference signer at levels 128 and 512 accepted one signature for two different long messages, including a 20,000-byte message. Signatures and messages at the exact non-overflow boundary supplied rejection controls. This is a practical fresh-message EUF-CMA forgery, not a hash-collision cost estimate. The XOF must process the complete input or reject unsupported message lengths before signing and verification.

### Reproducing

```sh
sh sign-22/reproduce_long_message.sh
```

The wrapper builds the submitted reference 128- and 512-bit signers in temporary directories and checks accepted long-message transfers and the boundary controls. It does not test the optimized binaries, whose input-limit and zero-output logic was checked in source.

## sign-22-7: The specified Gaussian width makes the proof vacuous within the required query budgets

Severity: High
Status: Proof gap
Layer: Design
Affected: Rhyme-128, -256, -384 and -512, SHAKE and SM3 profiles, reference and optimized implementations
Discovery: Moderate
Exploitation: None; the stated EUF-CMA and sEU-CMA bounds stop covering signing after about 2^32 to 2^34 queries, and no key recovery or forgery follows
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Theorem 4.3 (physical p. 41) proves statistical HVZK with simulation error `eps_zk = 4 eps + O(eps^2)` under the condition `sigma >= eta_eps(Z^{nD})`. Corollary 4 (EUF-CMA, p. 44), Corollary 5 (sEU-CMA, p. 45) and both parts of Theorem 4.6 (p. 46) then multiply the no-message or SIS/GA-MLWE advantage by `(1 + 4 eps)^{Q_S}`. The specification never states `eps`, but it follows from its own definitions. Section 2.7 (p. 11) uses `rho_s(x) = exp(-pi x^2 / s^2)`, and `Z^k` is self-dual, so the smallest `eps` with `eta_eps(Z^k) <= s` is exactly `theta(s)^k - 1`, where `theta(s) = sum_j exp(-pi s^2 j^2)`. Table 3 (p. 53) gives `sigma/sqrt(2 pi)` = 1.295870, 1.316036, 1.326374 and 1.335898, and the submitted `rhyme_cdt_g` tables realise exactly these standard deviations (`include/params_tables.h`, all SHAKE trees).

With `k = nD` = 2,560, 5,120, 7,168 and 10,240, this gives `eps` = `2^-35.50`, `2^-36.00`, `2^-36.29` and `2^-36.50`; Lemma 2.2's upper bound gives the same values. The multiplier therefore exceeds 2 once `Q_S` passes `2^33.0` to `2^34.0`, and its natural logarithm is about `7.6e8` to `1.5e9` at the required `2^64` messages per key and `5e13` to `1e14` at the `2^80` evaluation ceiling. At those budgets the bounds are vacuous: the multiplier alone is far larger than `2^lambda`, so they say nothing about forgery probability. The SM3 trees ship narrower widths that are not in Table 3 (`sigma_base` = 1.277834, 1.298280, 1.310093 and 1.318410). They give `eps` = `2^-34.2` to `2^-35.2`, and coverage ends at `2^31.6` to `2^32.7` queries.

This loss comes from Rhyme's chosen width, not from a generic reduction term. A width with `eps <= 2^-80` (for Rhyme-128, `sigma_base` about 1.80) would keep the multiplier below `1.0001` at `2^64` queries. The deviation the theorem bounds is real: the parity of the `D_{Z,2sigma}` masking noise has an exact per-coefficient bias of about `10^-15`. Its Kullback-Leibler divergence, however, is only about `2^-85` per signature, so even `2^80` signatures carry far less than one bit about the secret. A Rényi or KL argument could therefore plausibly restore a meaningful bound, but the submission contains none. The High rating records that the submitted security theorems cover fewer signing queries than the required per-key lifetime; no attack is claimed.

### Reproducing

```sh
python3 sign-22/certify_smoothing_budget.py
```

The certificate checks all 16 `params_tables.h` copies against Table 3, confirms that each `X'` CDT has the stated standard deviation, evaluates `eps` and the `(1+4eps)^{Q_S}` multiplier at `2^34`, `2^64` and `2^80` queries, and checks the theorem wording in the PDF when `pdftotext` is installed. As controls, it requires the exact `eps` not to exceed the Lemma 2.2 bound and requires an `eps <= 2^-80` width to keep the multiplier below 2 at `2^64` queries. It runs in under a second and makes no statistical measurement of signatures.

## sign-22-8: Rhyme-SM3 uses smaller challenge weights than specified, leaving every challenge space below its level

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SM3-128, -256, -384 and -512; reference and optimized implementations; Rhyme-SHAKE uses the specified weights
Discovery: Trivial
Exploitation: Generic challenge-guessing forgery from the public key costs about 2^108.1, 2^212.5, 2^308.4 and 2^425.0 trials; executed end to end at a toy weight
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AMCVNVCBAMYAOWTK23BPEA5Y45V4GRA2/)

The specification uses binary challenges, `c_i ∈ {0,1}` of weight τ, so the challenge space has `binomial(n,τ)` elements (physical p. 18), and its single parameter table gives τ = 30, 58, 113 and 115 (Table 3, p. 53). The security proofs carry a `1/|C|` term (Theorem 4.2, p. 38; Corollary 2, p. 40; Theorem 4.6, p. 46). All sixteen trees share one binary `SampleChallenge` (`src/sampler.c:195–220`) that sets τ positions to 1, and the verifier recomputes `c` from the transmitted `c_tilde` with it (`sign.c:514`). Rhyme-SHAKE sets `RHYME_TAU` to the Table 3 values, but all eight Rhyme-SM3 trees set 23, 44, 77 and 87 (`include/params_tables.h:18,177,386,600`). These are the smallest weights with `log2 binomial(n,τ) + τ ≥ λ`, the sizing for signed challenges, and give challenge spaces of 2^108.08, 2^212.46, 2^308.40 and 2^425.00. The archive's own history shows the SHAKE tables raised from these values in its final commit while the SM3 tables were left unchanged, and the submitted Rhyme-SM3 KAT signatures have binary challenges of exactly these weights.

Verification accepts `(c_tilde, z)` when `z` meets the norm bounds and `H(w, µ) = c_tilde` with `w = A·z − q·j·c mod 2q` (`sign.c:517–527`). A forger fixes `z` within the bounds and a target `c*`, computes `w*` from the public key, and hashes fresh messages until `SampleChallenge(H(w*, µ)) = c*`. Each trial succeeds with probability `1/binomial(n,τ)` and costs two hash calls and one sampler call.

A copy of the reference Rhyme-SM3-128 sources with only `RHYME_TAU` changed to 2 (2^14.99 challenges) gave a forgery after 35,367 trials without the signing key; the unmodified verifier accepted it and rejected it for another message. Weight 3 (2^21.40) took 3,450,601 trials.

### Reproducing

```sh
sh sign-22/reproduce_challenge_space.sh
```

The witness checks the sampler and τ in all sixteen trees, requires 20,000 sampled challenges per tree to be binary of weight exactly τ, and runs the toy forgery with an unmodified τ = 23 control.

## sign-22-9: The signature API ignores declared key lengths and over-reads short keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SM3 and Rhyme-SHAKE at all four levels; reference and optimized implementations
Discovery: Trivial
Exploitation: A caller-supplied public or secret key shorter than its declared length is read out of bounds; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; secret-key extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AMCVNVCBAMYAOWTK23BPEA5Y45V4GRA2/)
Follow-up source: [GitHub issue #236](https://github.com/ngcc-dev/ngcc-harness/issues/236)

`sig_verify` discards `pk_len_bytes` (`SIG_AlgorithmInstance.c:62`, identical in all sixteen trees). Once the signature decodes and passes the norm checks (`sign.c:491–502`), `crypto_sign_verify` unpacks the public key (`:504`), copying 32 bytes (`packing.c:40`) and bit-reading the rest of `CRYPTO_PUBLICKEYBYTES` (`:44`), and later absorbs the full length again (`sign.c:509`). Under AddressSanitizer, with a well-formed signature that needs no key, a 16-byte heap public key gave a 32-byte read past its end at `packing.c:40`, and a key one byte short gave a heap-buffer-overflow at `packing.c:44`, in every tree. Full-length keys ran cleanly. Callers that pass complete keys are unaffected.

Extended on 2026-12-12: `sig_sign` discards `sk_len_bytes` the same way (`SIG_AlgorithmInstance.c:51`, all sixteen trees). `crypto_sign_signature` unpacks the fixed `CRYPTO_SECRETKEYBYTES` layout (`sign.c:286`, `packing.c:62–75`), ending with the 32-byte PRF key at `:74`. A secret key one byte short, in a heap buffer of exactly the declared length, is read past its end at `packing.c:74` from `sig_sign` in every tree; full-length keys sign and verify cleanly. The secret key is the key owner's own input.

### Reproducing

```sh
sh sign-22/reproduce_short_pk.sh
```

It also checks a one-byte-short secret key in every tree; it builds all sixteen trees and takes about 80 seconds.

## sign-22-10: Rhyme-SM3 leaks its XOF buffers on every verification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SM3-128, -256, -384 and -512; reference and optimized implementations (same XOF state handling by source; the witness runs the reference); Rhyme-SHAKE is not affected
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running verifier; no disclosure or corruption
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19

The SM3 backend maps the streaming `rhyme_shake256_*` and `rhyme_shake128_*` calls onto `sm3_xof` states (`rhyme_xof.c:8–21`), whose squeeze grows a cache with `realloc` (`sm3_xof.c:77`). The streaming interface has no release call, and only the one-shot helper clears its state (`sm3_xof.c:175`), so every streaming XOF instance loses its cache. Under LeakSanitizer one verification leaked 2,944, 7,712, 14,272 and 15,488 bytes in 7 to 12 blocks at the four levels; the Rhyme-SHAKE builds leaked nothing. Signing uses the same wrappers but was not measured.

### Reproducing

```sh
sh sign-22/reproduce_verify_leak.sh
```

## sign-22-11: Concurrent signing reads another key's secret basis from static caches, so a co-resident key holder recovers that key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SHAKE and Rhyme-SM3, all four levels, reference and optimized implementations (identical `sign.c` per hash family); key recovery run for Rhyme-SM3-128 and -384
Discovery: Moderate
Exploitation: A caller who knows one secret key used in a signing process and receives its own signatures recovers the secret basis of any key the process signs with at the same time, and signs any message under it; single-threaded signing is unaffected
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; key recovery and forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [GitHub issue #143](https://github.com/ngcc-dev/ngcc-harness/issues/143)

`crypto_sign_signature` keeps the auxiliary-NTT forms of 2·B′ and s_tail, the short rows of the secret basis, in the function-static arrays `Bhat` and `shat` and rewrites them on every call (`src/sign.c:296–308`). Every rejection-loop iteration reads them for y_bottom = 2·B′X′ + e and z_bottom = y_bottom + s_tail·v (`:337–355`, `:386–393`), and the encoded result is returned with status 0 (`:423–431`). Nothing locks them, so when threads sign with keys A and B, A's caller can receive a response built from A's masks and B's rows. A's holder derives those masks from A's PRF key, the message and the published c_tilde, and finds the iteration by matching z1. Each such output then gives, for every short row, an exact linear equation over Z[x]/(x^N + 1) in B's row polynomials.

With the reference Makefile flags (GCC 15.2, `-O3`) and the ICCS DRBG serialised, two threads each signed 100 messages, one with key A and one with key B. At Rhyme-SM3-128, 72–94 of the 200 signatures differed from the serial ones and none verified under either key; 10–26 calls returned an error. Solving 30–50 of A's failing signatures slot by slot modulo 12289 recovered all 10,240 coefficients of B's short rows, and a secret key built from pk_B, these rows and an arbitrary PRF key signed a new message that verified under pk_B. Rhyme-SM3-384 (43,008 coefficients) behaved the same. One thread, or per-call arrays, returned only the serial signatures. Rhyme-SHAKE differs only in the e sampler and was not run, because its test build also fails in the rANS encoder.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected. Verification and key generation do not use the arrays.

Fix: Keep `Bhat` and `shat` in per-call storage and clear them before returning.

### Reproducing

```sh
sh sign-22/reproduce_concurrent_signing.sh
NGCC_LONG=1 sh sign-22/reproduce_concurrent_signing.sh
```

The witness checks the cached arrays in all 16 trees, builds Rhyme-SM3-128 with the reference flags, and runs 100 two-thread rounds with single-thread and per-call-array controls. Key A's holder then recovers key B from its own failing signatures and signs under pk_B. It takes 25–75 seconds; `NGCC_LONG=1` adds Rhyme-SM3-384, about 3.5 minutes in all.

## sign-22-12: Concurrent first verifications race on the lazily built rANS tables and reject honest signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Rhyme-SM3 and Rhyme-SHAKE, all four levels, reference and optimized implementations (one `src/encoding.c`); run for reference Rhyme-SM3-128, -512 and Rhyme-SHAKE-128 and optimized Rhyme-SHAKE-128
Discovery: Trivial
Exploitation: Honest signatures are rejected when several threads make the first verifications in a process; later calls are unaffected and nothing wrong is accepted
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #235](https://github.com/ngcc-dev/ngcc-harness/issues/235)

`crypto_sign_verify` calls `rhyme_encoding_init` (`src/sign.c:481`). That function returns if the plain `int` flag `tables_ready` is set, and otherwise builds both rANS tables and then sets the flag (`src/encoding.c:32,50–52`). `build_one` points the table's `lut` at a fresh 128 KiB `malloc` buffer before filling it (`:35–40`), and `decode_z` reads `T->lut[slot]` (`:183`). When two threads make the first verifications, one can swap in an unfilled buffer while the other, already past the flag, decodes through it. z then decodes wrongly and the challenge check fails. Each extra build also leaks a table.

With the reference Makefile flags (GCC 15.2, `-O3`) and a fresh process per trial, two threads rejected 29–72 of 400–600 honest first verifications at Rhyme-SM3-128, and eight threads 611–1,413 of 1,600–2,400. With eight threads, Rhyme-SM3-512 rejected 361–433 of 1,600, Rhyme-SHAKE-128 676–1,101, and the optimized Rhyme-SHAKE-128 702. One thread never rejected, and no process crashed. The ICCS API does not promise thread safety.

Fix: Build the tables once under `pthread_once`, or ship them as constant tables, and publish the flag only after `lut` is filled.

### Reproducing

```sh
sh sign-22/reproduce_first_verify_race.sh
NGCC_LONG=1 sh sign-22/reproduce_first_verify_race.sh
```

The witness checks the flag and the table build in all 16 trees, builds reference Rhyme-SM3-128 with its Makefile flags, and runs 200 fresh-process trials each with one, two and eight verifying threads. It takes about 5 seconds; `NGCC_LONG=1` adds Rhyme-SM3-512 and Rhyme-SHAKE-128 (about 20 seconds).

## sign-22-13: A failed `realloc` in `sm3_xof.c` zero-fills XOF output, yielding publicly recoverable `KeyGen(0)` keys and all-zero verification acceptance

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All 8 Rhyme-SM3 trees (Rhyme-SM3-128, -256, -384 and -512, Reference_Implementation and Optimized_Implementation); Rhyme-SHAKE trees use allocation-free fips202.c and are not affected
Discovery: Moderate
Exploitation: Failing a single fixed-size (96 B) candidate-owned realloc inside sig_keygen returns 0 with deterministic KeyGen(0) (publicly recognizable by pk[0..31] == 0^32), from which anyone recovers the exact signing key byte for byte and forges arbitrary fresh messages accepted by an unfaulted verifier; failing the final 32–128 B realloc in sig_verify also makes the verifier accept the public all-zero signature for any key and message
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; end-to-end KeyGen(0) secret-key recovery, unfaulted-verifier forgery across all 8 SM3 trees, and basis-reuse path by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #342](https://github.com/ngcc-dev/ngcc-harness/issues/342)

All eight Rhyme-SM3 trees route `rhyme_shake256_*` and `rhyme_shake128_*` through `rhyme_xof.c:8–21` to `sm3_xof.c`. Unlike the contest's `pseudoXOF`, `sm3_xof.c` calls the allocation-free `sm3hash(256, ...)` (`sm3_bit`) directly and manages its own output cache with `realloc(s->cache, alloc_bytes)` in `xof_generate` (Ref `sm3_xof.c:76–80`, Opt `sm3_xof.c:73–77`). When `realloc` returns `NULL`, `xof_generate` returns `-1`, and `state_squeeze` silently zero-fills the caller's output buffer (`memset(out, 0, outlen); return;`, Ref `sm3_xof.c:120–127`, Opt `sm3_xof.c:140–147`). Because every XOF wrapper returns `void`, `crypto_sign_keypair`, `crypto_sign_signature`, `crypto_sign_verify` (`src/sign.c:238–251,311–321,508–529`), `rhyme_keygen_basis` (`src/keygen/kg_main.c:72`) and the API entry points (`SIG_AlgorithmInstance.c:35–64`) continue on all-zero XOF outputs and return `0`.

Under the ignored-allocation-failure policy: (1) the failing `realloc` is candidate-owned in `sm3_xof.c` (`sm3hash` allocates nothing); (2) every affected allocation has a small, fixed, parameter-bounded size — 96 B (`3 * SEEDBYTES`) for `(seedA, seedB, key)` in `crypto_sign_keypair`, 64 B (`CRHBYTES`) for `buf64` in `rhyme_keygen_basis` and for `mu`/`rhoprime` in `crypto_sign_signature`, and 32, 64, 96 or 128 B (`CTILDEBYTES`) for `c_tilde2` in `crypto_sign_verify` — rather than being message-sized, making this completely distinct from `sign-22-6`'s 8,192-byte XOF input cap (although `sign-22-10`'s 2,944–15,488-byte per-verification cache leak can accumulate memory pressure in a long-running process); and (3) failing the single 96-byte `realloc` in `sig_keygen` permanently exposes the long-term signing key as the publicly computable `KeyGen(0)` constant, so the severity is High (matching `kem-19-8` and `sign-05-12`).

Built with `-O3 -std=c99` (plus `-march=native -mavx2 -DUSE_AVX2_SM3 -Wno-implicit-function-declaration` for the optimized trees, where `sm3.c:9` calls `rhyme_sm3_hash_avx2` without a header declaration) and `-Wl,--wrap=realloc`, all 8 of 8 Rhyme-SM3 trees (reference and optimized `-128`, `-256`, `-384`, `-512`) confirmed four paths:

- **`KeyGen(0)` secret-key recovery and unfaulted-verifier forgery:** failing only the 1st `realloc` (96 B) inside `sig_keygen` (`src/sign.c:243`) returned `0` with `pk[0..31] == 0^32` across distinct DRBG seeds. An independent unfaulted attacker computing `KeyGen(0)` offline from all-zero seeds recovered the exact `(pk, sk)` byte for byte and signed a fresh 24-byte message that an unfaulted `sig_verify` accepted (`0`), while rejecting a 1-bit modified message (`-1`) and rejecting the forgery under an unfaulted victim key (`-1`); unfaulted controls produced distinct keys with nonzero `pk[0..31]`.
- **Secret-basis reuse `B(0)`:** failing only the 2nd `realloc` (64 B, `src/keygen/kg_main.c:72`) inside `sig_keygen` across two distinct DRBG seeds returned `0` with distinct, nonzero public keys sharing the byte-identical secret basis `B(0)`. Reassembling a secret key from only the first public key, `B(0)` derived independently under the second seed, and an arbitrary PRF key signed a fresh 24-byte message accepted (`0`) by an unfaulted `sig_verify` (modified message `-1`).
- **Public all-zero signature acceptance in `sig_verify`:** failing only the final `realloc` in `sig_verify` (call #7 / 32 B at 128, #35 / 64 B at 256, #58 / 96 B at 384, #81 / 128 B at 512, `src/sign.c:525`) zero-filled `c_tilde2` and made `sig_verify` accept (`0`) the keyless public all-zero signature `(c_tilde = 0, z1 = 0, z_rest = 0)` on two distinct keys and 24-byte messages, versus `-1` unfaulted.
- **Short-message `mu` interaction with `sign-22-6`:** failing only the 64-byte `mu` `realloc` in `sig_sign` (`src/sign.c:315`) on a 24-byte message returned `0`; an unfaulted `sig_verify` rejected it on the 24-byte message (`-1`) yet accepted (`0`) it on an unrelated 9,000-byte message because `sign-22-6` also zero-fills `mu` once `|pk| + |m| > 8192`.

In the `Rhyme-SHAKE-128` control (and all 8 SHAKE trees by source), `rhyme_xof.c` wraps allocation-free `src/fips202.c`; runtime execution recorded `0` `realloc` calls in `rhyme_shake256_hash`, `sig_sign` and `sig_verify` (`0` 96-byte `realloc` calls in `sig_keygen`), distinct nonzero keys, and `-1` on the public all-zero signature.

Fix: Stream 32-byte SM3 counter blocks directly into the caller's output buffer in `sm3_xof.c` without a heap cache (or propagate allocation errors out of `xof_generate`, `state_squeeze`, `rhyme_xof.c` and every `SIG_AlgorithmInstance.c` entry point, wiping partial buffers and returning an error instead of zero-filling outputs).

### Reproducing

```sh
sh sign-22/reproduce_sm3_xof_realloc_oom.sh
NGCC_LONG=1 sh sign-22/reproduce_sm3_xof_realloc_oom.sh
```

The script checks the cited source lines across all 8 Rhyme-SM3 trees and all 8 Rhyme-SHAKE control trees, then builds reference `Rhyme-SM3-128`, optimized `Rhyme-SM3-128` (`-DUSE_AVX2_SM3`), reference `Rhyme-SM3-256` and the reference `Rhyme-SHAKE-128` control in a temporary directory with `-Wl,--wrap=realloc` and runs all four paths and controls (~10 seconds). `NGCC_LONG=1` runs all 8 Rhyme-SM3 trees (~70 seconds).

## sign-22-14: Key-generation basis solver runs variable-time Lehmer division, secret-dependent branching, and secret-sized heap reallocations on accepted keys

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Rhyme-SM3 and Rhyme-SHAKE, all four levels (128, 256, 384 and 512), reference and optimized implementations (all 16 trees share byte-identical `src/keygen/{kg_main.c,kg_solver.c,kg_zint.c,kg_ntt.c,kg_primes.c}`)
Discovery: Moderate
Exploitation: Local branch, hardware-division, call-count, and allocator traces directly on the accepted `rc = 0` key-generation attempt (`1` vs `2` `zi_gcd` calls and `1.87–1.89 MB` vs `8.60–8.77 MB` realloc volume across accepted keys); no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #495](https://github.com/ngcc-dev/ngcc-harness/issues/495)

All 16 submitted Rhyme trees (`Reference_Implementation` and `Optimized_Implementation` × `Rhyme-{SM3,SHAKE}-{128,256,384,512}`) share byte-identical key-generation solver sources `src/keygen/{kg_main.c,kg_solver.c,kg_zint.c,kg_ntt.c,kg_primes.c}` (SHA-256 prefixes `b7ce0a59a5cd9821`, `49a3a9605e165df9`, `4610bb5c4568ee4c`, `ce22cadb847e1149`, and `cb160ec70fabc76b`). `sig_keygen` -> `crypto_sign_keypair` (`src/sign.c:249`) -> `rhyme_keygen_basis` dispatches `kg_solve_coprime_descent` (`kg_main.c:108`) in 13 of 16 shipped Makefiles (all 8 Reference trees, all 4 Optimized SM3 trees, Optimized `Rhyme-SHAKE-256`, and the uniform harness build) and passes `-DUSE_DP1_CHECK` to dispatch `kg_check_dp1_coprime` (`kg_main.c:106`) in 3 Optimized SHAKE Makefiles (`128`, `384`, `512`). Both paths execute the same variable-time multi-precision solver machinery on the secret candidate basis `cols`:

- **Dynamic-width heap-growing integer arithmetic and Lehmer hardware division:** `zi_reserve` (`kg_zint.c:10`) grows limb buffers dynamically with `realloc` to secret-dependent bit lengths; `kg_zint.c:50–90,416–444` perform variable-length loops; and `zi_gcd` (`kg_zint.c:465–515`) runs Lehmer GCD with hardware unsigned division `uint64_t q = u / w2;` at `kg_zint.c:504`. Disassembly (`objdump -d`) confirms `1` hardware `div` instruction in `zi_gcd` under GCC `-O2` (audit run), `-O3`, and shipped Optimized `-O3 -march=native -mavx2`, and `2` hardware `div` instructions under Clang 21.1.8 `-O2` (audit run) and `-O3` (the standalone witness checks GCC `-O3`, Optimized GCC `-O3 -march=native -mavx2`, and Clang `-O3`).
- **Secret-dependent Gaussian elimination, dynamic CRT convergence, and early-exit minor folding:** `det_mod` (`kg_solver.c:76–91`) searches for nonzero pivots modulo `p` on secret matrix entries; `kg_ntt.c:13–22,50–54` uses variable-time `% p` and conditional branches; CRT resultant reconstruction skips primes where any NTT evaluation is zero and terminates once `stable >= 4` (`kg_solver.c:917` in descent, `:1122` in DP1); and minor folding terminates early (`coprime_early = 1`, `kg_solver.c:951` / `:1143`) as soon as the running GCD reaches `1` (skipping roughly 48% of remaining resultant work when the first two minors are already coprime).

Crucially, per-attempt instrumentation confirms that this leakage operates directly on the **accepted `rc = 0` key-generation attempt**, distinguishing it from zero-bit rejected-candidate leaks. Wrapping `kg_solve_coprime_descent`, `zi_gcd`, and `realloc` across Reference `Rhyme-SM3-128` keys (GCC `-O3`, every key verified with `sig_sign`/`sig_verify` `rc = 0`), accepted `rc = 0` attempts split cleanly between `1` `zi_gcd` call (`6,781–6,800` reallocs, `1.87–1.89 MB` across separate audit sweeps) and `2` `zi_gcd` calls (`13,007–13,147` reallocs, `8.60–8.77 MB`); the standalone witness's 6-key sweep records `5` keys with `1` `zi_gcd` at `1.87–1.88 MB` versus `1` key with `2` `zi_gcd` at `8.77 MB`.

Under Valgrind 3.26 Memcheck tainting only `seed[SEEDBYTES]` inside `rhyme_keygen_basis` (untainted controls `0` errors from `0` contexts across all builds), the standalone witness run on Reference `Rhyme-SM3-128` (GCC `-O3`, single-attempt seed) reports `4,440,300` errors across `117` contexts inside `kg_zint.c`, `kg_solver.c`, and `kg_ntt.c`, while separate full-matrix audit runs across full Reference/Optimized GCC `-O2`/`-O3` and Clang 21.1.8 `-O2`/`-O3` key generations report `20.8M–59.0M` errors across `99–183` contexts in the same solver files.

Although key generation is one-shot, `sign-22-spec.pdf` makes no constant-time claim, and no physical timing channel or key recovery has been demonstrated, replacing the ~1,700-LOC dynamic-`realloc` `zint`/solver core (`kg_zint.c` + `kg_solver.c`), Lehmer hardware-`div` GCD, secret-pivoting `det_mod`, dynamic CRT convergence loop (`stable >= 4`), and `coprime_early` minor-folding skip (~48% observed speedup when the first two minors are coprime) with fixed-width, allocation-free constant-time big-integer arithmetic, Bernstein–Yang divsteps, fixed-prime-count CRT, and branchless elimination over all minors requires a moderate algorithmic rewrite rather than a local patch. As an expected, unmeasured cost estimate, these constant-time replacements eliminate the `coprime_early` fast path and dynamic CRT early exit and increase worst-case key-generation latency and static stack/scratch footprint by a moderate factor (fixed upper-bound limb widths and full minor/prime evaluation rather than dynamic allocation and early termination). Under the remediation-burden floor (parallel to `kem-31-11` and `sign-26-8`), this finding is rated Medium.

Fix: Replace the dynamic-width `zint` arithmetic, Lehmer `div` GCD, secret-pivoting `det_mod`, data-dependent CRT termination, and `coprime_early` minor-folding early exit with fixed-width, allocation-free constant-time big-integer arithmetic, constant-time Bernstein–Yang divsteps, fixed-prime-count CRT, and branchless determinant/coprimality evaluation over all minors.

### Reproducing

```sh
sh sign-22/reproduce_keygen_solver_sidechannel.sh
```

The script verifies byte-identity of all five `src/keygen/*.c` files, cited lines, and Makefile solver dispatch across all 16 trees, confirms hardware `div` in `zi_gcd` via `objdump` under GCC (`-O3` and `-O3 -march=native -mavx2`) and Clang `-O3`, instruments 6 Reference `Rhyme-SM3-128` key generations (GCC `-O3`) with `--wrap` to observe the accepted `rc = 0` key split (`5` keys with `1` `zi_gcd` at `1.87–1.88 MB` vs `1` key with `2` `zi_gcd` at `8.77 MB`, every key signing and verifying cleanly), and runs Valgrind Memcheck on Reference `Rhyme-SM3-128` (GCC `-O3`) `rhyme_keygen_basis` comparing untainted (`0/0`) against tainted `seed` (`4,440,300` errors / `117` contexts; the broader `-O2`, Optimized, and Clang Valgrind runs were separate full-matrix audit runs). It takes about 13 seconds.

## sign-22-15: Signing reductions in `creduce` (shipped GCC `-O2`/`-O3`) and `zpntt.c` (Clang `-O2`/`-O3`) compile to secret-dependent branches

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Rhyme-SM3 and Rhyme-SHAKE, all four levels (128, 256, 384 and 512), reference and optimized implementations (all 16 trees share byte-identical `include/reduce.h` and `src/zpntt.c`)
Discovery: Moderate
Exploitation: Local branch traces on strictly secret per-signature masking polynomials in `creduce` (`include/reduce.h:21`, shipped GCC `-O2`/`-O3`) and long-term secret basis/mask polynomials in `zpntt.c:17,22,25` (Clang `-O2`/`-O3`) during every signature; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #508](https://github.com/ngcc-dev/ngcc-harness/issues/508)

All 16 submitted Rhyme trees (`Reference_Implementation` and `Optimized_Implementation` × `Rhyme-{SM3,SHAKE}-{128,256,384,512}`) share byte-identical `include/reduce.h` (SHA-256 prefix `db742e0d621ed395`) and `src/zpntt.c` (SHA-256 prefix `99d8db1d5fab0e11`). Distinct from `sign-22-14` (keygen) and `sign-22/constant_time.md`'s existing GCC `-Os` division lead, compiler code generation turns routine modular reductions during `sig_sign` into secret-dependent conditional jumps under both major compilers on disjoint helpers:

- **GCC (`-O2` harness and shipped `-O3` / `-O3 -march=native -mavx2` across all 16 trees):** `creduce` (`include/reduce.h:21`, `if (t > Q / 2) t -= Q;`, whereas line `:22` lowers to `cmovl`) compiles to conditional jumps (`jg`/`jle` in `rhyme128_ntt`, invoked via `src/ntt.c:60–61,80–81,93–96` inside `compute_w` at `src/sign.c:51–63`) operating on strictly secret per-signature masking polynomials `y1` and `y_rest = 2·B′·X′ + e`. In addition, `freeze2q` (`include/reduce.h:36`, called via `pack_w` at `src/packing.c:82`) emits 1 conditional-branch context on `w` (secret on rejected signing iterations and publicly derivable on the accepted iteration). Under GCC, `src/zpntt.c` compiles branchlessly (`0` Valgrind headers).
- **Clang 21.1.8 (`-O2` and `-O3`, Reference and Optimized):** Clang compiles `include/reduce.h` branchlessly (`0` headers), but lowers the ternary modular reductions in `zpntt_mont_mul`, `addm`, and `subm` (`src/zpntt.c:17,22,25`) to conditional jumps (`ja`/`jb` in `rhyme128_zpntt_fwd`) operating on long-term secret `B.row_small`/`s_tail` and secret mask `X`.

Disassembly (`objdump -d -l`) confirms conditional jumps at `reduce.h:21` (and reports `:36`) in Optimized `Rhyme-SM3-128` at exact shipped GCC flags (`-O3 -march=native -mavx2 -DUSE_AVX2_SM3`) and at `zpntt.c:17,22,25` in Reference `Rhyme-SM3-128` under Clang `-O3`. Under Valgrind 3.26 Memcheck on `sig_sign` (`Rhyme-SM3-128`, after warming lazy `zpntt_init`/rANS tables and tainting only secret bytes `sk + CRYPTO_PUBLICKEYBYTES`; untainted controls `0` errors on Reference GCC `-O3` and Reference Clang `-O3` in the witness, and across all builds in separate audit runs):

- Reference GCC `-O2` (harness default; run by the witness under `NGCC_LONG=1`): `0` `zpntt.c`, `20` `reduce.h:21` (`creduce`), `1` `reduce.h:36` (`freeze2q`) error headers.
- Reference GCC `-O3` (shipped) and Optimized GCC `-O3 -march=x86-64-v3 -mavx2 -DUSE_AVX2_SM3` (default witness runs): `0` `zpntt.c`, `12` `reduce.h:21`, `1` `reduce.h:36` error headers.
- Reference Clang 21.1.8 `-O2` (`NGCC_LONG=1`) and `-O3` (default witness run; Optimized Clang `-O3` verified in a separate audit run): `24` (`-O2`) and `72` (`-O3`) `zpntt.c:17,22,25` error headers, `0` `reduce.h` headers.

Replacing the conditional updates in `creduce`/`freeze`/`freeze2q` (`include/reduce.h`) and `zpntt_mont_mul`/`addm`/`subm` (`src/zpntt.c`) with bit-masking protected by a compiler barrier (`__asm__ volatile("" : "+r"(mask))`) reduces both `reduce.h` and `zpntt.c` Valgrind headers to `0` on Reference `Rhyme-SM3-128` under both GCC `-O3` and Clang `-O3` while emitting byte-identical verifying signatures (`rc = 0`, `vrc = 0`). Because remediation is local and no physical timing channel or key recovery has been demonstrated, this finding is rated Low.

Fix: Implement `creduce`, `freeze`, and `freeze2q` in `include/reduce.h` and `zpntt_mont_mul`, `addm`, and `subm` in `src/zpntt.c` using arithmetic bit-masks with an optimization barrier (or verified branchless constant-time select primitives) so neither GCC nor Clang re-introduces conditional jumps.

### Reproducing

```sh
sh sign-22/reproduce_sign_creduce_zpntt_branches.sh
NGCC_LONG=1 sh sign-22/reproduce_sign_creduce_zpntt_branches.sh
```

The script verifies `include/reduce.h` and `src/zpntt.c` byte-identity and cited lines across all 16 trees, checks `objdump -d -l` conditional jumps for shipped Optimized `Rhyme-SM3-128` GCC (`reduce.h:21`, reporting `:36`) and Reference `Rhyme-SM3-128` Clang `-O3` (`zpntt.c:17,22,25`), and runs Valgrind Memcheck on `Rhyme-SM3-128` `sig_sign` across Reference GCC `-O3` and Clang `-O3` untainted controls (`0` errors), Reference/Optimized GCC `-O3` (`12` `reduce.h:21` + `1` `reduce.h:36`, `0` `zpntt.c`), Reference Clang `-O3` (`72` `zpntt.c`, `0` `reduce.h`), and a local branchless barrier patch on Reference `Rhyme-SM3-128` (`0`/`0` under both GCC `-O3` and Clang `-O3` with byte-identical verifying signatures). It takes about 37 seconds (`NGCC_LONG=1` adds Reference GCC `-O2` and Reference Clang `-O2` tainted runs).

## sign-22-16: Theorem 4.2's printed lossy-soundness term exceeds 1 by 2^+8,298 to 2^+38,100, vacating Rhyme's sole printed QROM EU-CMA bound

Severity: High
Status: Proof gap
Layer: Design
Affected: Rhyme-128, -256, -384 and -512, SHAKE and SM3 profiles (all 8 parameter sets across all 16 Reference and Optimized trees); `sign-22-spec.pdf` §4.2 Theorem 4.2 (physical pp. 38–39 / printed pp. 36–37), Corollary 3 (p. 40 / p. 38) and §4.5 Theorem 4.6 bullet 2 (p. 46 / p. 44)
Discovery: Moderate
Exploitation: None beyond existing Rhyme findings; the printed Corollary 3 and Theorem 4.6 bullet 2 QROM bound is vacuous even at Q_S = 0, Q_H = 0, and no new forgery or universal distinct-challenge collision is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #553](https://github.com/ngcc-dev/ngcc-harness/issues/553)

In `sign-22-spec.pdf` §4.2 Theorem 4.2 (physical pp. 38–39 / printed pp. 36–37), Rhyme claims statistical $\varepsilon_{\mathrm{ls}}$-lossy soundness for `Rhyme_ID` with

$$\varepsilon_{\mathrm{ls}} = \frac{1}{|\mathcal{C}|} + \frac{(4B + 1)^{(k + l)n}}{q^{kn}}, \qquad B = \max(B_1, B_2).$$

Evaluated against all 16 submitted `include/params_tables.h` and `include/params.h` trees (`Reference_Implementation` and `Optimized_Implementation` × `Rhyme-{SHAKE,SM3}-{128,256,384,512}`), the printed $(4B + 1)^{(k+l)n} / q^{kn}$ term exceeds `1` by **`2^+8,297.82` to `2^+38,099.66`** across all 8 parameter sets (`Rhyme-SM3-128..512`, with $(B_1, B_2) = (382, 573), (582, 1202), (599, 1634), (903, 2180)$: `2^+8,297.82`, `2^+17,786.06`, `2^+24,652.72`, `2^+38,002.06`; `Rhyme-SHAKE-128..512`, with $(B_1, B_2) = (388, 581), (598, 1219), (605, 1654), (916, 2209)$: `2^+8,323.41`, `2^+17,837.92`, `2^+24,715.61`, `2^+38,099.66`).

This is a **printed-bound failure**, not a universal collision proof. Domain compression alone does not establish the distinct-challenge collision required by the lossy-soundness definition for every matrix, and the withdrawn scaled toy search did not establish that stronger claim. As printed, however, Theorem 4.2 supplies no non-vacuous $\varepsilon_{\mathrm{ls}}$; therefore Corollary 3 (QROM EU-NMA, physical p. 40 / printed p. 38) and Theorem 4.6 bullet 2 (physical p. 46 / printed p. 44) — Rhyme's **sole printed QROM EU-CMA and sEU-CMA security bound**, carrying $8(Q_H + 1)^2 \varepsilon_{\mathrm{ls}}$ with no classical-forking fallback — cannot support the claimed security already at `Q_S = 0, Q_H = 0`. This complements `sign-22-7`, whose $(1 + 4\varepsilon)^{Q_S}$ factor becomes vacuous beyond $Q_S \approx 2^{33}$. No new forgery beyond existing Rhyme findings is demonstrated.

Fix: Reprove Theorem 4.2 with a valid, non-vacuous lossy-soundness bound and repair the dependent Corollary 3 and Theorem 4.6 bullet 2 reductions, or withdraw those printed QROM claims and establish EU-CMA security through a valid computational `SelfTargetSIS` / QROM Fiat–Shamir-with-aborts reduction. Do not infer a universal distinct-challenge collision from domain cardinality alone.

### Reproducing

```sh
python3 -B sign-22/reproduce_thm42_lossy_pigeonhole.py
```

The pure-stdlib witness audits `params_tables.h` and `params.h` across all 16 submitted `Rhyme-SHAKE` and `Rhyme-SM3` trees (and `sign-22-spec.md` when present) and recomputes the exact printed exponents (`+8,297.82` to `+38,099.66`) directly from the shipped $(B_1,B_2)$ values. It performs no scaled-collision search and asserts no universal pigeonhole or forgery claim.

## sign-22-17: `Sample_Z` performs secret-indexed `exp_lut` table lookups (3.2–7.4 KiB) and early-breaks its `V[t]` scan, exposing `y_1` and `v` on accepted signatures

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Rhyme-SM3 and Rhyme-SHAKE, all four levels (128, 256, 384 and 512), Reference and Optimized implementations (all 16 trees)
Discovery: Trivial
Exploitation: Secret-indexed reads across `3,168`–`7,448` B (`50`–`117` aggregate 64-byte-line equivalents from `ceil(bytes/64)`, not measured physical cache-line footprints) of `exp_lut` by `|y_1[i]|` and `|y_1[i] + V[t]|` and per-coefficient early-break loop iterations in `Sample_Z` whose trip count directly equals the secret offset index of `v[i] = z_1[i] - y_1[i]` on every accepted signature (unmasking `y_1` and exposing `z_bottom = y_bottom + s_tail * v`); no physical timing/cache measurement or key recovery is demonstrated; rated Medium under the remediation-burden floor
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior Sample_Z table and early-exit triage in sign-22/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for the issue report, with NGCC source audit across 16 trees and representative compiled-code/Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #609](https://github.com/ngcc-dev/ngcc-harness/issues/609)

Across all 16 submitted Rhyme trees (`{Reference,Optimized}_Implementation × Rhyme-{SM3,SHAKE}-{128,256,384,512}`), the eight `Rhyme-SM3` trees share byte-identical `src/sampler.c` (SHA-256 prefix `e341e1ff99092645`, `Sample_Z` at lines `318–369`) and the eight `Rhyme-SHAKE` trees share byte-identical `src/sampler.c` (`3a169c0fb374d7c1`, identical `Sample_Z` at lines `342–393`). Invoked on every signing iteration from `crypto_sign_signature` (`src/sign.c:381` in the audited Reference SM3-128 layout), `Sample_Z` tabulates `static uint64_t exp_lut[RHYME_YMAX + 1]` in `.bss`, spanning `50` to `117` aggregate 64-byte-line equivalents (`ceil(bytes/64)`, not measured physical footprints) across the eight parameter sets (`include/params_tables.h`):

| Parameter set | `N` | `vl` (`RHYME_VLEN_0` / `RHYME_VLEN_1`) | `RHYME_YMAX` | `exp_lut` bytes | Aggregate 64-byte-line equivalents |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `Rhyme-SM3-128` | `256` | `13` / `14` | `395` | `3,168` B | `50` |
| `Rhyme-SHAKE-128` | `256` | `13` / `14` | `401` | `3,216` B | `51` |
| `Rhyme-SM3-256` | `512` | `13` / `14` | `595` | `4,768` B | `75` |
| `Rhyme-SHAKE-256` | `512` | `15` / `14` | `612` | `4,904` B | `77` |
| `Rhyme-SM3-384` | `512` | `15` / `14` | `613` | `4,912` B | `77` |
| `Rhyme-SHAKE-384` | `512` | `15` / `14` | `619` | `4,960` B | `78` |
| `Rhyme-SM3-512` | `1,024` | `15` / `14` | `917` | `7,344` B | `115` |
| `Rhyme-SHAKE-512` | `1,024` | `15` / `14` | `930` | `7,448` B | `117` |

For every coefficient `i = 0 .. N - 1`, `Sample_Z` indexes `rho_y = exp_lut[ay]` by the secret mask magnitude `ay = |y_1[i]|`, then loops `t = 0 .. vl - 1` over candidate offsets `vv = V[t]`, skips out-of-range candidates via `if (zc > B0 || zc < -B0) continue;`, indexes `rho_z = exp_lut[azc]` by `azc = |y_1[i] + V[t]|`, and immediately terminates the scan via `if (T < cum) { z1->coeffs[i] = (int32_t)zc; v->coeffs[i] = vv; accepted = 1; break; }` (aborting the entire polynomial early at `if (!accepted) return 0;`). On an **accepted** signature, `z_1` is transmitted publicly while `y_1` and `v` must remain secret; because the inner loop exits at the exact accepted index `t`, its trip count `t + 1` directly equals the index of `v[i] = z_1[i] - y_1[i]` in the public table `V`, unmasking `y_1[i]` and exposing the secret multiplier `v` in `z_bottom = y_bottom + s_tail * v` (`src/sign.c:381, 386–394` in Reference SM3-128).

Symbol inspection (`nm -S`) confirms `.bss` `exp_lut` sizes from `3,168` B (`Rhyme-SM3-128`) to `7,448` B (`Rhyme-SHAKE-512`), and Valgrind 3.26.0 Memcheck on `Rhyme-SM3-128` confirms `0` errors on untainted controls versus `1,894` errors on isolated `Sample_Z` (tainting only `y_1` after warming `exp_lut`) across all four compiler/flag builds (`gcc` 15.2.0 `-O2`/`-O3` and Clang 21.1.8 `-O2`/`-O3`), plus `Sample_Z` table-index and branch frames in full public-API `sig_sign` (`sig_verify == 0`).

**Caveat on issue #609's suggested fix:** Issue #609 suggests replacing `exp_lut[ay]` and `exp_lut[azc]` with direct online calls to `exp_neg_q62`. However, `exp_neg_q62` (`src/sampler.c:285–292` in SM3, `:309–316` in SHAKE) is **not constant-time**: it executes two 128-bit unsigned divisions (`((unsigned __int128)num << 62) / S` and `t / LN2_Q62`, lowering to variable-time `__udivti3` / hardware `div`), an early return `if (m >= 63) return 0;`, and a secret-dependent shift `(e_q63 >> 1) >> m`. Making `Sample_Z` constant-time across all 16 trees requires replacing `exp_neg_q62`'s 128-bit divisions with precomputed fixed-point reciprocal multiplications for `1 / SY2X2` and `1 / LN2_Q62`, branchless shift clamping, full-polynomial rejection accumulation, and unconditional evaluation across all `vl = 13..15` `V[t]` candidates plus one baseline `rho_y` evaluation if both table lookups are removed (`1 + vl = 14..16` exponential evaluations per coefficient). Candidate-only work is `N × vl = 3,328..15,360` evaluations; baseline plus candidates is `N × (1 + vl) = 3,584..16,384` evaluations per signing attempt across `N = 256..1,024`, with masked `V[t]` selection—a Moderate rewrite that sets severity to Medium under the remediation-burden floor (distinct from `sign-22-14`, `sign-22-15`, and `sign-22-18`).

Fix: Eliminate `exp_lut` and `exp_neg_q62`'s 128-bit divisions in `src/sampler.c` by computing `exp(-x^2 / (2\sigma_y^2))` online via fixed-point reciprocal multiplications, branchless range/shift masking, and constant-time `expm_p63` polynomial evaluation for one baseline plus all `vl` candidates per coefficient, selecting `(z_1[i], v[i])` with arithmetic masks without early `break` or early `return 0`.

### Reproducing

```sh
sh sign-22/reproduce_sample_z_explut_sidechannel.sh
```

The standalone shell witness audits `src/sampler.c` and `include/params_tables.h` across all 16 Reference and Optimized SM3/SHAKE trees, including per-level `RHYME_N`, `RHYME_YMAX`, and `RHYME_VLEN_0/1` assertions. Representative builds verify compiled `nm -S` `.bss` `exp_lut` sizes on Rhyme-SM3-128 and Rhyme-SHAKE-512 (`3,168` B and `7,448` B) and `__udivti3` emission from `exp_neg_q62`; Valgrind Memcheck runs isolated `Sample_Z` (`clean=0`, `taint=1,894` across GCC and host x86-64 Clang `-O2`/`-O3`) and full `Rhyme-SM3-128` `sig_sign` (`sig_verify == 0`). It does not dynamically execute all 16 trees and takes about 5 seconds.

## sign-22-18: `zp_fwd` emits hardware `idiv`/`div` (plus Clang fast-path branches) on secret signing operands and `sign.c:352` branches per NTT slot

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Rhyme-SM3 and Rhyme-SHAKE, all four levels (128, 256, 384 and 512), Reference and Optimized implementations (all 16 trees by source); compiled disassembly covers the four level-128 trees under both GCC and Clang at `-O2` and `-O3`, and Valgrind covers Rhyme-SM3-128 only
Discovery: Trivial
Exploitation: Variable-latency x86-64 hardware `idiv`/`div` instructions (plus secret-dependent 32/64-bit divisor-range conditional branches under Clang `-O2`/`-O3`) execute in `zp_fwd` (`src/sign.c:152–160`) on long-term secret `2 * B.row_small` and `s_tail`, secret Gaussian masks `X`, and secret rejection offsets `v`, alongside per-slot `while (t >= p) t -= p;` branches at `src/sign.c:352` (and `zp_add_lift` at `:171–179`) on every signature; no physical timing channel or key recovery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior zp_fwd idiv and sign.c:352 loop triage in sign-22/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for the issue report, with NGCC source audit across 16 trees and representative level-128 GCC/Clang disassembly plus Rhyme-SM3-128 Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #623](https://github.com/ngcc-dev/ngcc-harness/issues/623)

Across all 16 submitted Rhyme trees (`{Reference,Optimized}_Implementation × Rhyme-{SM3,SHAKE}-{128,256,384,512}`), the eight `Rhyme-SM3` trees share byte-identical `src/sign.c` (SHA-256 prefix `fda8855d719d35dd`) and the eight `Rhyme-SHAKE` trees share byte-identical `src/sign.c` (`d7cd70d72bf4ccc7`, differing only on line `:334` `SampleGauss` vs `SampleGaussE`). None of the 16 candidate `Makefile`s enables `-flto` (`-O3` in Reference, `-O3 -march=native` in Optimized; `-O2` / `-O2 -mavx2` in the uniform evaluation harness). Because `zpntt_prime()` is defined across a translation-unit boundary in `src/zpntt.c:28` (returning `P = kg_prime(0) = 2147473409 = 0x7fffa801`), the modulus `p` is runtime-opaque inside `src/sign.c`, producing two secret-dependent signing-time arithmetic leaks distinct from `sign-22-14`, `sign-22-15`, and `sign-22-17`:

1. **Hardware `idiv`/`div` (and Clang fast-path branches) in `zp_fwd` (`src/sign.c:152–160`).** `zp_fwd` computes `int64_t v = a->coeffs[i] % (int64_t)p; if (v < 0) v += p;` on four secret inputs during every `crypto_sign_signature` call: `2 * B.row_small[r][cidx]` (`:305`, long-term short secret basis), `s_tail[r]` (`:307`, long-term secret vector), `X[cidx - 1]` (`:343`, per-attempt secret Gaussian masks), and `v` (`:389`, secret rejection-sampler offset). Both x86-64 GCC 15.2.0 and Clang 21.1.8 emit hardware division instructions in `sign.o` in the 16 tested builds comprising four level-128 `{SM3,SHAKE} × {Ref,Opt}` trees × `{GCC,Clang}` × `{-O2,-O3}` (`4` `idiv` under GCC `-O2` and `-O3`; `16` `idiv`/`div` under Clang `-O2`; `80` `idiv`/`div` under Clang `-O3`). The other twelve level trees are covered by the source audit, not by these compiled builds. In addition, Clang's x86-64 64-bit signed remainder lowering emits a runtime range-test branch (`(dividend | divisor) >> 32 == 0`, `shr $0x20; je`) selecting between 32-bit `div` and 64-bit `idiv`, creating secret-dependent conditional jumps inside `zp_fwd` itself.
2. **Data-dependent modular subtraction loop at `src/sign.c:352` (and centered lift at `:171–179`).** Inside the mod-`p` NTT inner product `t = \sum_{cidx=1}^{D\_SOLVE-1} zpntt_mont_mul(Bhat[r][cidx-1][j], Xhat[cidx-1][j])`, line `:352` reduces `t` via `while (t >= p) t -= p;`, executing a secret-dependent number of iterations per NTT slot (`2` conditional jumps in `sign.o` under GCC `-O2`/`-O3`, `1` under Clang `-O2`/`-O3`), while `zp_add_lift` (`:171–179`) conditionally subtracts `p` via `if (v > p / 2) v -= p;` on secret `y_rest` and `z_rest`.

Under Valgrind 3.26.0 Memcheck on `Rhyme-SM3-128` `sig_sign` (tainting `sk + CRYPTO_PUBLICKEYBYTES` after warming `zpntt_init`), untainted controls report `0` errors, while all four GCC/Clang `-O2`/`-O3` builds hit `sign.c:352` and Clang `-O2`/`-O3` additionally reports conditional-branch contexts at `sign.c:154–155` (`38` frames at Clang `-O3`). Exposing `ZPNTT_P = 2147473409u` as a compile-time constant (or Barrett/Montgomery reduction) and replacing `if (v < 0) v += p;`, `if (v > p / 2) v -= p;`, and `while (t >= p) t -= p;` with fixed-count arithmetic bit-masks protected by compiler value barriers eliminates 100% of `idiv`/`div` instructions in `sign.o` and 100% of top-frame Valgrind hits at those sites under both GCC `-O3` and Clang `-O3` while emitting byte-identical verifying signatures (`rc = 0, vrc = 0`), confirming a local repair (`Low`).

Fix: Expose `ZPNTT_P = 2147473409u` as a compile-time constant (or use division-free Barrett/Montgomery reduction) in `zp_fwd` (`src/sign.c:152–160`), and replace `while (t >= p) t -= p;` (`src/sign.c:352`) and `if (v > p / 2) v -= p;` (`zp_add_lift`, `:176`) with fixed-count branchless masked subtractions protected by compiler value barriers across all 16 trees.

### Reproducing

```sh
sh sign-22/reproduce_zp_fwd_div_sign_branch.sh
```

The standalone shell witness audits `src/sign.c` (including the `zp_fwd(vhat, &v)` call at line 389), `src/zpntt.c`, and `Makefile`s (when present) across all 16 trees. It verifies `idiv`/`div` and `sign.c:352` conditional jumps (plus Clang's `shr $0x20` fast-path branches) in 16 `sign.o` builds covering only the four level-128 `{SM3,SHAKE} × {Ref,Opt}` representatives × two compilers × two optimization levels, runs Valgrind Memcheck on `Rhyme-SM3-128` `sig_sign` across GCC and host x86-64 Clang `-O2`/`-O3`, and verifies a local compile-time-`P` + masked-subtraction control (`0` `idiv`/`div`, `0` patched-site top-frame hits, byte-identical verifying signatures). The other twelve trees are source-audited only. It takes about 6 seconds.
