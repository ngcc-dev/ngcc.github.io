<!-- synchronized report: kem-36/report.md -->
Candidate: TRIKE
Family: Code-based
Archive: [TRIKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/TRIKE.zip) (SHA-256: `03956a13fde3d402513bfcf9942f2b04fd23e98b01a3dc52b48938b9c89fe4d6`)

## kem-36-1: The specified TRIKE decoder rejects every tested honest ciphertext

Severity: High
Status: Confirmed
Layer: Design
Affected: TRIKE specification; all four implementations use a different rule
Discovery: Trivial
Exploitation: Trivial correctness failure for the specified algorithm
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)

TRIKE's PDF defines the bit-flipping threshold as `max(Tnow,T′)`, repeats that return value in Algorithm 8, and explains that the decoder uses the larger threshold. Every submitted implementation instead computes `min(Tnow,T′)`.

The difference is decisive. In a paired whole-KEM test where the libraries differed only in this expression, the shipped `min` decoder recovered 1,000/1,000 honest TRIKE-2 shared secrets. The literal PDF `max` decoder recovered 0/1,000: the API still returned success, but every derived shared secret was wrong. Hence the specified scheme is nonfunctional, while the implementation and its KATs instantiate a materially different decoder. Any DFR claim must identify and analyze the actual rule.

### Follow-up Analysis

Zhenyu Xiong and Mingsheng Wang's [2026-09-30 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/) identifies an independent defect in the same specified decoder: Algorithm 8 omits the original syndrome term when updating the syndrome, while the source retains it. This gives a second reason that the specified decoder differs from the implemented one; the post does not independently retest the `max`/`min` differential above and does not change this finding's classification.

### Reproducing

```sh
make -C kem-36 lib/libTRIKE-2.so
python3 security/trike_threshold_differential.py --trials 1000
```

The script builds an isolated copy with the literal PDF expression and compares both complete KEMs on identical deterministic trials.

## kem-36-2: Withdrawn — Algorithm 9 already uses binomial collision counts

Severity: Info
Status: Withdrawn
Layer: Design
Affected: None; the frozen specification and submitted implementations use the same binomial formula
Discovery: Trivial
Exploitation: None; the original claim resulted from misreading PDF notation
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)
Follow-up source: [TRIKE team's correction](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4D2SSOK2HD6DKIEXYRJMHPNX35WPZSDK/)

Withdrawn on 2026-10-20. Visual inspection of Appendix Algorithm 9 (frozen PDF, physical p. 29) shows `C(cnt_{u,j},2)` and `C(μ,2)`, not squared multiplicities. Text extraction rendered the stacked binomial notation misleadingly as `cnt²` and `μ²`. The original report and its certificate evaluated that nonexistent squared formula, so their rejection conclusion does not apply to TRIKE.

The submitted source also uses binomial collision counts. The team's reply correctly identifies the notation; no fix to this formula is required. This withdrawal concerns only kem-36-2 and does not assess the team's other proposed revisions.

### Reproducing

```sh
python3 kem-36/reproduce_weak_key_test.py
```

The updated check confirms the binomial source formula in all eight submitted reference and optimized trees. The PDF notation was checked visually; this script does not parse or certify it.

## kem-36-3: Decapsulation fails to free the private h0 buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All four reference and four optimized implementations
Discovery: Trivial
Exploitation: Repeated decapsulation exhausts process memory; no secret disclosure or cryptographic break demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)

`kem_dec` allocates a padded buffer `h0`, copies the first private parity-check block into it, and never frees it. The function frees its other eleven heap buffers before returning. The omission is present in every submitted parameter set in both implementation families.

The reporters observed an AddressSanitizer direct leak and approximately 2,064 bytes retained per TRIKE-2 call and 16,400 bytes per TRIKE-7 or TRIKE-9 call. This supports resource exhaustion in a long-running decapsulation service, but neither memory disclosure nor control-flow impact is shown.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/) proposes adding `free(h0)` after `free(t0)` in each of the eight affected decapsulation functions. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-36/reproduce_implementation_issues.py
```

The static certificate isolates `kem_dec`, confirms the unmatched `h0` allocation, and checks that the other temporaries are freed in all eight source trees.

## kem-36-4: Boundary weak-key classes are omitted from the DFR bound

Severity: Medium
Status: Proof gap
Layer: Design
Affected: TRIKE weak-key rejection and DFR analysis, all parameter sets
Discovery: Moderate
Exploitation: The target-level failure bounds are not established for adjacent unfiltered key classes; no excessive DFR is demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)

Appendix Tables 12–14 derive complete filtering only for weak-key classes at or beyond the selected boundary `m0`. For the adjacent unfiltered classes `m0-1`, the specification instead reports zero failures in `10^7` experiments for TRIKE-1/2/3/5 and `10^6` for TRIKE-7/9. Those experiments give only 95% upper confidence limits of about `2^-21.67` and `2^-18.35`; they do not establish failure probabilities at the claimed `2^-128` through `2^-512` scales.

This is an evidence gap, not evidence that the true DFR is as high as those confidence limits. In particular, zero observed failures supplies no lower bound on the boundary-class DFR and no concrete failure-oracle or key-recovery attack follows from the reported experiment.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/) proposes fitting the failure model separately for the boundary classes and including their density-weighted DFR in the total bound. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-36/reproduce_spec_proof_gaps.py
```

The certificate locates the two unfiltered-boundary statements, their experiment counts, and their confidence limits in the submitted PDF.

## kem-36-5: The weak-key reduction assumes the secret parity checks are public

Severity: Medium
Status: Proof gap
Layer: Design
Affected: TRIKE Theorem 4 and its claimed weak-key-rejection security loss
Discovery: Moderate
Exploitation: The stated reduction cannot test its required predicate from the actual public key; no IND-CCA attack demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)

Normative KEM.KeyGen (Algorithm 4) publishes `pk = (sigma,r2)` and retains `(h0,h1,h2)` in the secret key. Theorem 4 nevertheless begins its reduction with “public key `pk = (h0,h1,h2)`” and has the reduction decide whether that tuple passes the private weak-key predicate. An IND-CCA instance for the actual scheme does not reveal those parity checks, so the described reduction cannot perform its first step.

Conditioning key generation on a rejection event of probability `rho` can still be related to the original distribution by a generic statistical-distance bound of order `rho`. The report does not claim the conditioned scheme is insecure; it records that the specification's exact multiplicative reduction and its quoted negligible bit loss are not proved by the stated argument.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/) proposes dropping Theorem 4 and accounting for weak keys on the DFR side instead. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-36/reproduce_spec_proof_gaps.py
```

The certificate checks both the actual public-key assignment in Algorithm 4 and the incompatible public-key assumption in Theorem 4.

## kem-36-6: Decapsulation addresses depend on the secret support

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All four reference and four optimized implementations
Discovery: Moderate
Exploitation: Repeated fine-grained secret-address dependence in decapsulation; no observation trace or key recovery demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's TRIKE analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/)

Decapsulation copies the sparse secret supports `h0_idx`, `h1_idx`, and `h2_idx` from the secret key into the decoder. The reference `calc_upc_block` then computes `idx_to = (i + idx[k]) mod r` and reads `s[idx_to/8]`; its memory addresses therefore expose the support positions repeatedly throughout decoding. The optimized rotation path likewise derives its load offsets from secret shifts. The early-exit comparison used by some paths adds a smaller timing dependency.

This contradicts the specification's statement that the reference implementation was designed to execute in constant time and that the optimized implementation preserves constant-time behavior (p. 12). The finding confirms the address dependence only; the reporters did not capture a cache or power trace and did not recover a key.

Constant-time fix (moderate, hence Medium): replace secret-indexed rotations with an oblivious rotation, such as a masked barrel shifter or a BIKE-style constant-time decoder, and use a masked ciphertext comparison. This is a substantial decoder rewrite, but published techniques exist.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6LRD73BAIXBHGRSZRC7Z7XUMNGGVDY27/) proposes register-level rotation for the secret-support operations and a masked ciphertext comparison. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 kem-36/reproduce_implementation_issues.py
```

The certificate traces the index from the secret key into the syndrome address in every submitted source tree.

## kem-36-7: TRIKE shares the generic unsalted-FO multi-ciphertext loss, no TRIKE-specific weakness

Severity: Info
Status: Confirmed
Layer: Design
Affected: TRIKE-2, -5, -7 and -9 specification and implementations, in common with other unsalted deterministic FO KEMs
Discovery: Moderate
Exploitation: None specific to TRIKE; with T observed ciphertexts under one key, one shared secret is found in about 2^l/T public encapsulations, which does not break the required single-challenge IND-CCA2 game
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-10-03
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MM2JSFZV6NOP4XH3EKBO3RGK4R5LVGPO/)

Reference: [Andreeva et al., ePrint 2025/343](https://eprint.iacr.org/2025/343)

TRIKE encapsulation samples one `l`-bit message and deterministically derives both ciphertext and shared secret from it and the public key, without a salt (Algorithm 5, physical p. 7; `KEM_AlgorithmInstance.c:242–273`). Given `T` ciphertext fingerprints under one key, public re-encapsulation therefore recovers one message and its shared secret after about `2^l/(T+1)` trials; for `T=2^32` this is about `2^224` encapsulations for TRIKE-5 and `2^480` for TRIKE-9. The scaled witness confirms the mechanism on the submitted code.

This is recorded for information. The amortization is the generic multi-ciphertext loss of any unsalted deterministic FO KEM whose message length equals its target, a property shared by many submissions and by standardized designs. It is not a break of the single-challenge IND-CCA2 game required by the call, and the `2^80` evaluation budget limits chosen decapsulation queries rather than the number of honest ciphertexts available to such a passive search. TRIKE's specification makes no multi-target claim beyond its IND-CCA2 statement and adds nothing that would make the loss worse than in the generic case. A public salt, or a message longer than the target level, would prevent the amortization.

### Reproducing

```sh
make -C kem-36 reproduce-multitarget
python3 kem-36/reproduce_multitarget_bounds.py
```

The native scaled witness links the unmodified submitted encapsulation and decapsulation code, forces only the small model message, checks the single global RNG read, and requires the recovered key to match both parties. The certificate checks the full-size source paths and the `2^l/T` accounting; the full searches are extrapolated.

## kem-36-8: TRIKE resets the external DRBG for deterministic re-encryption

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TRIKE-2, -5, -7 and -9 reference implementations
Discovery: Trivial
Exploitation: Encapsulation and FO re-encryption agree only for the particular external RBG stream; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

`generate_error_vector` hashes `msg || r2`, resets a local external `DRNG_ctx` from that value, and draws the deterministic error vector (`sample.c:230–244`). Encapsulation and decapsulation both call it to make the FO re-encryption comparison (`KEM_AlgorithmInstance.c:252,353`). This is XOF/PRG functionality: changing the RBG mapping makes honest ciphertexts fail verification.

The bundled `drng.c` gives a working frozen implementation. The Low defect is making correctness depend on a nominally external RBG rather than a specified deterministic expander.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id kem-36-8
```

## kem-36-9: Same-key multi-instance decoding puts three TRIKE sets below target

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Submitted TRIKE-5, -7 and -9 under one reused encapsulation key; TRIKE-2 does not cross in the checked model through `2^80` sessions
Discovery: Non-trivial
Exploitation: Conditional `2^255.682`, `2^383.990` and `2^511.404` bit-operation estimates; full-size decoding not executed
Credit: Yongge Wang, with AI assistance
Date: 2026-11-01
Original source: [Wang's PKC Forum publication post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/EGVF5KFURYZWTINU2KQILECGE6HIPI5V/)

TRIKE publishes `u = e0+r1*e1+r2*e2` and `v = e0+t1*e1+t2*e2` for fresh total-weight-`t` errors (specification Algorithm 5). Together these are a public `[3r,r]` syndrome-decoding instance. One ciphertext gives `r` cyclic rotations of the target; repeated honest encapsulations under one key give more targets. Those ciphertexts must be independently generated by other parties, with ephemeral errors unknown to the attacker; attacker-generated encapsulations do not supply unknown decoding targets. Recovering the true `(e0,e1,e2)` exposes `m = c2+L(e0,e1,e2)` and the public `K(m,c)` derivation. This route concerns decoding the public ciphertext relation, independently of decoder implementation details.

| Submitted set | Honest ciphertexts | DS-DOOM time | Memory, bits | Target |
|---|---:|---:|---:|---:|
| TRIKE-5 | `2^47` | `2^255.682` | `2^78.290` | 256 |
| TRIKE-7 | `2^63` | `2^383.990` | `2^96.178` | 384 |
| TRIKE-9 | `2^63` | `2^511.404` | `2^97.599` | 512 |

These are the first below-target points in May and Sá Diogo's pinned DS-DOOM estimator; the previous exponents remain above target. TRIKE-2 is a control at `2^146.699` after `2^80` sessions. The TRIKE-7 crossing is just 0.010 bits below target, so modest alternative cost conventions could erase it. The estimator counts cyclic rotations of each ciphertext as related targets. The paper's much earlier TRIKE-1 crossing concerns a specification-only set that was not submitted. The pinned estimator, controls, and public ciphertext-to-key equations establish the model crossings, hence Critical / Confirmed. No full-size decoding or end-to-end key recovery was performed.

### Reproducing

```sh
NGCC_ESTIMATOR_PYTHON=/path/to/python-with-numpy-scipy python3 security/reproduce_code_multi_instance.py kem-36
```

The witness checks all three first crossings, preceding controls and the TRIKE-2 control against the hash-pinned estimator.

## kem-36-10: Failed helper allocations give zero or public-derived keys

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: TRIKE-2, -5, -7 and -9, reference and optimized implementations
Discovery: Moderate
Exploitation: If one helper allocation fails, key generation returns a working key pair whose secret is computable from public data, encapsulation returns a zero or public-derived shared secret, and decapsulation returns an all-zero key for any ciphertext; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; key-exposure consequences and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GBQBTMDRJMECPVAGR77HYNZNATRZWREA/)

TRIKE ignores the status of every contest helper and returns 0 from `kem_keygen`, `kem_enc` and `kem_dec` (`src/KEM_AlgorithmInstance.c:212,290,380`). The helpers return an error without writing their output when an internal allocation fails. Several such failures leave secrets at public values:

- `generate_secret_key` seeds its expander with `init_random_number` without checking it (`src/sample.c:184`). On failure the secret parity checks come from the all-zero DRBG state. The key pair still works for its owner, and an attacker rebuilds the same secret key from the public key and decrypts all traffic to it.
- `hash_length_m` copies its zero-initialised buffer when `pseudohash` fails (`KEM_AlgorithmInstance.c:137–142`), so the shared secret is zero.
- If the error vector's `calloc` fails, `generate_error_vector` returns with `e = 0` (`src/sample.c:232–233`). If its seeding fails (`:239`), `e` comes from the zero state. If the hash of `e` fails, the message is sent unmasked. In each case the attacker recovers the message, and with it the key, from the ciphertext.
- If the final hash in decapsulation fails, the returned key is zero for any ciphertext.

The witness confirms each case in all eight trees against unfaulted controls.

The failing allocations are fixed-size buffers inside the helpers or the error-vector `calloc`, and no remote way to force them is shown. The key-generation case persists for the key's lifetime.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted results from public data. The lasting key-generation case fails inside the contest's provisional helper, which a replacement need not have. The candidate's own error-vector allocation has a fixed size and affects only the call in which it fails. The attacker cannot cause either failure.

### Reproducing

```sh
sh kem-36/reproduce_fail_open.sh
```

The witness wraps `malloc` and `calloc` to fail exactly the targeted allocation and checks the attacker's key against the honest parties' in each case.

## kem-36-11: Decapsulation ignores the declared ciphertext length

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TRIKE-2, -5, -7 and -9, reference and optimized implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short ciphertext; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GBQBTMDRJMECPVAGR77HYNZNATRZWREA/)

`kem_dec` casts the input to the fixed-size `ciphertext_t` without comparing `ct_len_bytes` with the ciphertext size (`src/KEM_AlgorithmInstance.c:294–300`). A ciphertext one byte short, in a heap buffer of exactly the declared length, produces an AddressSanitizer heap-buffer-overflow read of 32 bytes (64 at TRIKE-7 and -9) at `:341` in all eight trees; the full-length control is clean. Callers that always pass the advertised ciphertext size are unaffected.

### Reproducing

```sh
sh kem-36/reproduce_short_ciphertext.sh
```

## kem-36-12: Near codewords put the TRIKE decoding failure rate far above its stated bound

Severity: High
Status: Confirmed
Layer: Design
Affected: Submitted TRIKE-2, -5, -7 and -9; the reference and optimized trees share the decoder parameters and threshold rule; measured on the reference decoder
Discovery: Non-trivial
Exploitation: At least about 2^5 decoding failures are expected among 2^80 honest TRIKE-2 decapsulations; failure-based key recovery is not demonstrated for the submitted parameters
Credit: Alessandro Annechini, Alessandro Barenghi and Gerardo Pelosi; measurements on the submitted parameters by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-02
Original source: [Annechini, Barenghi and Pelosi, "A Key Recovery Attack on TRIKE Based on Decoding Failures", ePrint 2026/2935](https://eprint.iacr.org/2026/2935)
Follow-up source: [Annechini's 2026-12-03 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SAI6NGLGSBQSJEXQH5RFABTT4SGXQRFP/); [TRIKE team's 2026-12-04 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/YRGLDAH5T32L6W72MXYD5N46QEBBBJ2E/)

A near codeword of block `b` is `x^a*h_b` in that block and zero elsewhere. Its syndrome `x^a*h_b^2` has weight `d`, not about `d*t`, so an error vector that overlaps one in many positions leaves the bit-flipping counters near zero. The paper bounds the decoding failure rate (DFR) below by `sum_l zeta(l)*eps(l)`, where `zeta(l)` is the probability that an honest error's largest overlap with the `3r` near codewords is `l`, and `eps(l)` is the failure rate at that overlap. Its figures (DFR at least `2^-53.72` at level 1, key recovery with `2^66.7` decryption queries and a `2^65.52` decoding step) are for a later specification revision with smaller blocks and no TRIKE-2, not for the submitted sets.

For the submitted sets, `eps(l)` was measured with the submitted decoder on keys from `kem_keygen`; `zeta(l)`, from the paper's formula, matched the largest overlaps of honest errors from `generate_error_vector`. With 95% lower limits for `eps`:

| Set | Stated DFR (Table 1, p. 10) | Lower bound | Overlaps used |
|---|---:|---:|---|
| TRIKE-2 | `2^-128` | `2^-74.8` | 15–17 of `d = 35` |
| TRIKE-5 | `2^-256` | `2^-128.0` | 24, 26 of 55 |
| TRIKE-7 | `2^-384` | `2^-222.6` | 38, 42 of 83 |
| TRIKE-9 | `2^-512` | `2^-269.0` | 45, 50 of 111 |

Smaller overlaps are omitted, so the true rates are higher.

§4.4 (p. 24) makes the PKE `δ`-correct exactly when the DFR is below `δ`. At TRIKE-2, an attacker who encapsulates to the victim's key and observes `2^80` decapsulations expects at least about `2^5` failures, each visible as a wrong key. The paper turns such failures into key recovery from the over-represented distances of a secret block, validated on a toy set. The query count for the submitted TRIKE-2 has not been computed, and at the bound the roughly `2^13` failures of the paper's level-1 estimate would take about `2^88` queries, so this is High rather than Critical. At TRIKE-5, -7 and -9, no failure is expected within `2^80` queries.

Follow-up response: the authors summarised the paper in the PKC Forum, quoting `2^66.9` decryption queries for its TRIKE-1 where the PDF gives `2^66.7`. The [TRIKE team's 2026-12-04 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/YRGLDAH5T32L6W72MXYD5N46QEBBBJ2E/) acknowledges that near codewords raise the DFR above the bounds its IND-CCA analysis assumes. The team plans to revise the decoder and to include near codewords in its DFR analysis and parameter design.

### Reproducing

```sh
sh kem-36/reproduce_near_codeword_dfr.sh
NGCC_LONG=1 sh kem-36/reproduce_near_codeword_dfr.sh
```

The default run checks the shared decoder rule, a near codeword's syndrome weight, honest decodings and round trips, and the overlap distribution, then prints the TRIKE-2 bound (about 30 s on 14 cores). `NGCC_LONG=1` adds TRIKE-5, -7 and -9 (about two minutes). It does not attempt key recovery.

## kem-36-13: Key generation, weak-key testing, and error sampling index memory with secret supports and message-derived positions

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: TRIKE-2, -5, -7 and -9; all four reference and four optimized implementations (byte-identical `src/sample.c`)
Discovery: Moderate
Exploitation: Secret-dependent memory indexing across all three public KEM APIs (`weak_key_test` over `15,581`–`114,043` B / `15.22`–`111.37` KiB, spanning `>= 244`–`1,782` 64-byte cache lines depending on alignment, key-vector scatter, and repeated error-vector scatter in `kem_enc` and `kem_dec` FO re-encryption) plus GCC `-O2` secret-dependent branching in `lmod32_r`; no cache trace or end-to-end key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #485](https://github.com/ngcc-dev/ngcc-harness/issues/485)

All eight submitted trees (`{Reference,Optimized}_Implementation/TRIKE-{2,5,7,9}/src/sample.c`) share a byte-identical `sample.c` (SHA-256 `fd8a4b4cf7a3fe7a409d2c810f5816764556b819545126fee57b9a1dfcb4177c`) whose secret-dependent indexing is reachable through all three public KEM APIs:

- **Key generation and weak-key filtering (`kem_keygen` → `generate_secret_key`, `KEM_AlgorithmInstance.c:182` Ref / `:193` Opt):** `weak_key_test()` runs on every candidate key, including the accepted long-term secret key `(h0_idx, h1_idx, h2_idx)`. It indexes `dist[]` (`PARAM_R = 15,581`–`114,043` B, `15.22`–`111.37` KiB, spanning `>= 244`–`1,782` 64-byte cache lines depending on `calloc` alignment, over up to `55,278` pairwise distances at TRIKE-9) via `dist[lmod32_r(...)]++` at `sample.c:31,50,69` and `dist[mod32_r(...)]++` at `:88,107,126`, then accumulates `cnt[dist[i]]++` at `:36,55,74,93,112,131`. `generate_secret_key()` then scatters the accepted secret support into `h0/h1/h2[h*_idx[i] >> 3]` at `sample.c:197–199`.
- **Encapsulation and FO decapsulation (`kem_enc` at `KEM_AlgorithmInstance.c:252` Ref / `:263` Opt; `kem_dec` at `:353` Ref / `:364` Opt, prior to ciphertext comparison):** both call `generate_error_vector()`, which scatters `PARAM_T` (`263`–`877`) secret message-derived positions into `e0/e1/e2[pos >> 3]` at `sample.c:252–254` (`R_ZMM_SIZE_BYTES = 1,984`–`14,272` B per block; `R_SIZE_BYTES = 1,948`–`14,256` B indexed, `31`–`223` 64-byte cache lines on 64-byte-aligned buffers).

This contradicts `kem-36-spec.pdf` §2.3–2.4 (physical p. 12), which state that the reference implementation is designed to be constant-time and that the optimized implementation preserves constant-time behavior.

Compiler and Valgrind audit findings (with source-line corrections to the original report, where `mod32_r` `dist[]` increments are at `:88,107,126` rather than `:88,105,122`, `cnt[dist[i]]++` is at `:36,55,74,93,112,131`, and `h0/h1/h2` scatter is at `:197–199` rather than `:192–194`):

- Under `GCC 15.2 -O2`, `lmod32_r()` (`sample.c:10`) is additionally lowered to a secret-dependent branch (`cmp $0xffffc322; jbe` on TRIKE-2), whereas `pos = pos % PARAM_R` at `sample.c:250` compiles via multiply-shift with zero `div`/`idiv` instructions in `sample.o`.
- In separate GCC `15.2 -O2` and Clang `21.1.8 -O2` audit runs under Valgrind 3.26.0 Memcheck on TRIKE-2 (`Reference` and `Optimized`), all untainted controls report `0` errors. Tainting the secret seed in `generate_secret_key()` produces `7,456` errors under GCC (hitting `sample.c:10,31,50,69,88,107,126,197–199`) and `5,671` errors under Clang (hitting `:31,50,69,88,107,126,197–199`). Tainting `msg` in `generate_error_vector()` produces `1,052`–`1,054` errors under both compilers (hitting `:252–254`), and tainting `sk` in full unmodified `kem_dec()` confirms live hits at `sample.c:252–254` in both Reference and Optimized builds under both compilers. Incidental Valgrind hits in `ICCS/drng.c:182` stem from TRIKE's seeding of the contest DRNG (`kem-36-8`). The registered standalone witness script (`kem-36/reproduce_sample_secret_indexing.sh`) builds and tests TRIKE-2 Reference and Optimized only under the single selected `$CC` (default `gcc`) at `-O2` rather than running both compilers in one pass; setting `CC=clang` reproduces the Clang `-O2` case separately.

This finding is distinct from `kem-36-6` (which covers `decoder.c` and `compare_vec`). It is rated Medium (upgraded from the reporter's Low) under the remediation-burden floor: eliminating `weak_key_test()`'s up-to-111.37 KiB (`114,043` B) secret-indexed distance histogram over up to `55,278` pairwise distances of the accepted secret key requires a moderate algorithmic rewrite, alongside constant-time bit scatter in `generate_secret_key()` and `generate_error_vector()` and compiler-safe branchless reduction in `lmod32_r()`.

Fix: Replace the secret-indexed distance histogram in `weak_key_test()` with a constant-time oblivious algorithm (such as an oblivious sorting network followed by branchless run-length multiplicity accumulation), replace the sparse bit scatters in `generate_secret_key()` (`sample.c:197–199`) and `generate_error_vector()` (`sample.c:252–254`) with full-vector masked scans, and harden `lmod32_r()` (`sample.c:10`) against compiler branch generation.

### Reproducing

```sh
sh kem-36/reproduce_sample_secret_indexing.sh
```

The standalone witness checks 8-tree byte-identity (and SHA-256) of `src/sample.c`, exact source lines, and `KEM_AlgorithmInstance.c` call sites across all Reference and Optimized sets; then builds TRIKE-2 with the single selected `$CC` (default `gcc`) at `-O2` to inspect `objdump` of `sample.o` (confirming `0` `div`/`idiv` instructions and, when `$CC` is GCC, `lmod32_r` branching at `sample.c:10`) and run Valgrind Memcheck on TRIKE-2 Reference and Optimized builds for `generate_secret_key`, `generate_error_vector`, and full unmodified `kem_dec` against `0`-error untainted controls. The dual-compiler GCC/Clang figures above were established in separate `$CC`-selected runs (pass `CC=clang` to exercise Clang `-O2`).

## kem-36-14: bit_flip_decode silently returns void on calloc failure, causing kem_dec to return 0 with the implicit-rejection shared secret

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TRIKE-2, -5, -7 and -9; all four Reference_Implementation trees (src/decoder.c:113–124) and all four Optimized_Implementation trees in their default shipped CMake configuration (AVX512_AVAILABLE=OFF in CMakeLists.txt:5, compiling src/decoder.c:310–321)
Discovery: Moderate
Exploitation: Failing either candidate-owned calloc (unsat_cnt or s, 1,984 B to 1,368,516 B) inside bit_flip_decode leaves e = (0, 0, 0) and makes kem_dec return 0 with the secret implicit-rejection key K(sigma2, ct) (ss_dec != ss_enc) on any valid ciphertext; no secret key or session key is exposed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #570](https://github.com/ngcc-dev/ngcc-harness/issues/570)

Across all four Reference trees (`src/decoder.c:113–124`, byte-identical) and all four default-CMake Optimized trees (`src/decoder.c:310–321`, byte-identical and compiled whenever `AVX512_AVAILABLE` and `VPCLMUL_AVAILABLE` default to `OFF` in `CMakeLists.txt:4–5`), `bit_flip_decode` and its caller `decode` have return type `void`. Inside `bit_flip_decode`, `unsat_cnt = calloc(PARAM_N, sizeof(uint32_t))` (`186,972`–`1,368,516` B) and `s = calloc(R_ZMM_SIZE_BYTES, sizeof(uint8_t))` (`1,984`–`14,272` B) are checked with `if (unsat_cnt == NULL || s == NULL) { free(unsat_cnt); free(s); return; }`, leaving the caller's zero-initialized error vectors `(e0, e1, e2) = (0, 0, 0)` untouched.

`kem_dec` (`src/KEM_AlgorithmInstance.c:347–380` Ref / `:358–391` Opt) proceeds with `e = (0, 0, 0)`, fails the FO re-encryption check `compare_vec(e, e_calc)` against weight-`PARAM_T` `e_calc`, substitutes `sigma2`, and returns `0` (success) with the deterministic implicit-rejection key `K(sigma2, ct)` (`ss_dec != ss_enc`). Unlike `kem-36-10` (where helper and `sample.c` allocation failures yield zero or publicly computable keys), `K(sigma2, ct)` remains blinded by secret `sigma2` (`Q1 = No` → Low). Note that when `-DAVX512_AVAILABLE=ON` (or `-DVPCLMUL_AVAILABLE=ON`) is manually passed to Optimized CMake, `Optimized_Implementation/.../src/decoder.c:143–156` compiles the vectorized `bit_flip_decode`, which avoids `calloc` and instead allocates six workspace buffers via unchecked `aligned_alloc(64, ...)` (crashing with `SIGSEGV` on `NULL` dereference rather than returning `0`). (`calculate_syndrome` at `decoder.c:83–89` Ref / `:280–286` Opt also returns `void` on `calloc` failure, though single-site failure on iteration 0 leaves `s = s_init` and is corrected by later iterations.)

Fix: Change `calculate_syndrome`, `bit_flip_decode`, and `decode` to return an `int` status, check all allocations (including `aligned_alloc` in the AVX-512 path), and propagate allocation failure out of `kem_dec` with a non-zero error return after zeroing temporary buffers.

### Reproducing

```sh
sh kem-36/reproduce_decode_calloc_fail_open.sh
```

The standalone witness verifies `src/decoder.c` across all eight Reference and Optimized trees and `CMakeLists.txt` defaults across all four Optimized trees, builds unmodified Reference and default-CMake Optimized `TRIKE-2` in a temporary directory with `-Wl,--wrap=calloc`, and confirms that failing either `unsat_cnt` or `s` in `bit_flip_decode` makes `kem_dec` return `0` with `K(sigma2, ct)` (< 2 seconds).
