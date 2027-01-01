<!-- synchronized report: kem-13/report.md -->
Candidate: DKEM (Ding Key Encapsulation)
Family: Lattice (Module-LWE)
Archive: [DKEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/DKEM.zip) (SHA-256: `862f40ba424253bae7fadbc9c2f54a568b77e0f97fba4728c5fd1e4e826dddc7`)

## kem-13-1: DKEM's rejection key does not bind the full ciphertext

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All DKEM parameter sets and submitted implementation families
Discovery: Trivial
Exploitation: Rejected ciphertexts sharing `c2` share a key; no IND-CCA or shared-secret recovery attack shown
Credit: Jieyu Zheng (GitHub @zhengjieyu)
Date: 2026-09-25
Original source: [ngcc-harness issue #16](https://github.com/ngcc-dev/ngcc-harness/issues/16)

Specification Algorithm 16 derives the rejection key as `KDF(rej || c2)`, omitting the `c1` component of `ct = c1 || c2`. The twelve submitted `dkecca.c` copies do the same (`dkecca.c:109–111`). Thus distinct rejected ciphertexts with the same `c2` return the same key, violating full-ciphertext key binding. With access to decapsulation outputs, comparing a ciphertext's key to that of a changed-`c1` ciphertext also distinguishes acceptance from rejection, contrary to the specification's §5.3 claim that implicit rejection provides no validity signal. This does **not** establish an IND-CCA break or a way to recover an honest party's secret key or session key; the submitted IND-CCA proof explicitly models this `c2`-only rejection derivation.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_rejection_binding.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

For each parameter set, the witness checks an honest encapsulation, two distinct rejected `c1` values with the same `c2` and identical decapsulation keys, and a changed-`c2` control with a different key. It exercises the archived reference implementation; the identical rejection derivation in optimized and additional sources was checked statically.

## kem-13-2: Malicious public key defeats DKEM's contributory key derivation

Severity: Medium
Status: Confirmed
Layer: Design
Affected: DKEM-128, DKEM-256, and DKEM-512
Discovery: Trivial
Exploitation: Fresh encapsulations to a malicious public key produce a repeated, predictable key; protocol impact depends on how the key is used
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

The specification's §3 says DKEM is “contributory by construction” because both parties affect the reconciled secret. This claim fails for an attacker-supplied public key whose polynomial vector is zero. In Algorithm 11, the sender's product with that vector vanishes; the remaining doubled, small error produces a zero reconciliation signal and an all-zero raw shared secret. Algorithm 14 and `dkecca.c` then derive the final key from that raw secret alone, so fresh sender coins and distinct ciphertexts all yield the same `KDF` output. The ciphertext's `c2` also exposes the coins because it XORs them with the zero raw secret. This holds for each submitted parameter set and does not depend on weaknesses of the placeholder hash functions.

The witness gives 64 distinct ciphertexts but one shared key across 64 encapsulations for each parameter set, versus 64 distinct keys with an honestly generated public key. For DKEM-128 and DKEM-256 the repeated key is exactly `sm3hash(256, 0^32)`. This is a malicious-public-key contributiveness and key-binding failure; it does not establish an IND-CCA break for honestly generated keys or show that a recipient accepts these ciphertexts under an honestly generated secret key. Including fresh sender input in the final key derivation would prevent this particular repeated-key outcome; any broader public-key or ciphertext binding claim needs its own analysis.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_malicious_key.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

For each parameter set, the witness encapsulates 64 times to an honestly generated public key (control: 64 distinct keys) and 64 times to the same key with its polynomial vector zeroed and `rho` kept. It checks distinct ciphertexts and distinct `c2` values but a single key, and for 32-byte keys that the key equals `sm3hash(256, 0^32)`. The source-level trace, identical in all three `Reference_Implementation/DKEM-*` instances, is Algorithm 11's zero public vector, `dkecpa.c:174–186` (the sender's reconciled secret), `dke_utils.c:97–105,172–176` (signal and raw-secret extraction), and `dkecca.c:65–76` (the final key and `c2`).

## kem-13-3: A 16-bit NTT butterfly silently breaks honest DKEM-512 sessions

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: DKEM-512 scalar reference, NEON, Cortex-M4, and auto-detected natural-order AVX2 intrinsic paths; the official packed-assembly AVX2 build is unaffected
Discovery: Moderate
Exploitation: Honest encapsulation and decapsulation disagree about once per 2^11 trials; no key recovery demonstrated
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-28
Original source: [NGCC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GD3QWKLXKTRIRKCMKCOHTFRLBQN3REES/)
Follow-up source: [DKEM/DKEX/ADKEX team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NRJXWUW3IRBVMQZEGW3DNPUVK6PW7YLG/), [Sun Shuzhou's recheck](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XCBIRRBK5PRUUSJ6OWVVCFC5B43UHLXS/), and [the team's wider-backend update](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/R6FDY3X75YFNUEMAUMEXLMTC5CCWPCY7/)

Table 1 and §3.4 claim a DKEM-512 reconciliation-failure probability of at
most about `2^-167`. The scalar forward NTT instead stores both butterfly sums
in `int16_t` (`DKEM-512/ntt.c:78–88`). With `q = 7681`, legitimate lazy
intermediates can exceed the signed 16-bit range and wrap on the submitted
platform. The corrupted decapsulation transform then fails re-encapsulation
and selects the implicit-rejection key, but the API still returns success. Sun
reports an observed honest mismatch rate near `2^-11`; this also invalidates
the shipped implementation's §5.2.5 failure-boosting estimate. The `q = 3329`
DKEM-128 and -256 sets have substantially more headroom and are controls.

### Follow-up Analysis

The team confirms 12 mismatches in 20,000 and 21 in 40,000 scalar DKEM-512 sessions, as well as the same defect in the submitted NEON and Cortex-M4 backends. Its official packed-assembly AVX2 build reduces between layers and is unaffected. Sun's follow-up confirms the repair on those paths but reports 21 failures in 24,000 sessions through the natural-order AVX2 intrinsic chain selected by default when the sources are built without `DKE_NTT512_PACKED`; this is not the official optimized build. Instrumentation made every observed overflow/failure depend only on the public ciphertext, which supports limiting this finding to correctness rather than secret-key leakage.

The team's later review confirms the same missing reductions in the non-default `DKE_NTT512_RB` and `DKE_NTT512_ASM` forward transforms. It reports fixed-scalar equivalence over 700,000 transforms per configuration and no failures in its post-fix session tests; the official packed path remains unchanged.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/8e3417a) proposes Barrett-reducing all coefficients after the length-64 and length-8 forward-NTT layers in the reference and NEON code, and reducing between the two four-layer Cortex-M4 passes. This section records the proposal without evaluating it.

For the three natural-order AVX2 configurations, the team proposes the corresponding changes in [commit `5900418`](https://github.com/dkemdkex/dkem-dkex/commit/5900418). This section records that proposal without evaluating it.

### Reproducing

```sh
make -C api harness
make -C kem-13
python3 kem-13/reproduce_ntt_overflow.py \
  kem-13/lib/libDKEM-128.so kem-13/lib/libDKEM-256.so \
  kem-13/lib/libDKEM-512.so
```

With a fixed DRNG seed, the witness finds a silent DKEM-512 mismatch within
2,000 honest sessions while 3,000 sessions in each lower set agree. It checks
that `kem_dec` returns `0` on the mismatching session. This is a deterministic
failure witness, not an independent statistical estimate of the `2^-11` rate
or a failure-oracle key-recovery attack.

## kem-13-4: DKEM ignores input lengths before fixed-size reads

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128, -256, and -512 API implementations; runtime witness on the reference DKEM-128 decapsulator
Discovery: Trivial
Exploitation: Malformed-input out-of-bounds read and process termination; no disclosure demonstrated
Credit: DKEM / DKEX / ADKEX team
Date: 2026-10-01
Original source: [Team's PKC Forum follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HDVKBBLQ27XTZDNG5KU6BECX3Y4TT754/)

`kem_enc` discards `pk_len_bytes`, and `kem_dec` discards both `sk_len_bytes` and `ct_len_bytes`, before the implementation parses fixed-size objects (`KEM_AlgorithmInstance.c:39–55`). A caller-supplied truncated key or ciphertext is therefore read beyond its allocation. The team confirms the same pattern in every DKEM implementation and reports reproducing it with AddressSanitizer.

The local witness passes a one-byte-short honest ciphertext to the reference DKEM-128 decapsulator and requires an AddressSanitizer heap out-of-bounds read. It demonstrates no returned memory disclosure, write, or control-flow effect, so the finding is Low.

### Proposed fixes

The team's [fix commit](https://github.com/dkemdkex/dkem-dkex/commit/c6c2faa) proposes validating every input length before reading input or drawing randomness and returning `-2` for a mismatch. This section records the proposal without evaluating it.

### Reproducing

```sh
make -C kem-13 reproduce-truncated
```

## kem-13-5: DKEM returns an unwritten key buffer when its KDF fails and a stale-stack key pair when its seed expansion fails

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128, -256 and -512 key generation and DKEM-512 encapsulation and decapsulation, reference implementation (optimized, AArch64 and Cortex-M4 trees identical by source)
Discovery: Moderate
Exploitation: If the KDF's allocation fails, encapsulation returns success without writing the shared secret, and decapsulation of an invalid ciphertext returns the caller's buffer instead of the rejection key; the value returned is whatever the caller's buffer held; if the seed-expansion allocation in key generation fails, `kem_keygen` returns 0 with the DRNG coins published as the matrix seed and the secret sampled from an unwritten noise seed
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; DKEM-512 consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to key generation by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LZTZZMTHFMSIZEDJ63DMV2PP2F7AK4OK/)
Follow-up source: [GitHub issue #217](https://github.com/ngcc-dev/ngcc-harness/issues/217)

At DKEM-512 the 64-byte key-derivation function `dke_kem_kdf` calls the contest's `pseudohash` through a `void` path (`dkecca.c:31–38`). When the helper's internal allocation fails, it returns without writing the output. Encapsulation then returns 0 with the shared-secret buffer untouched. Decapsulation writes the rejection key with the same KDF (`dkecca.c:111`) and then substitutes the real key only for a valid ciphertext. If that KDF fails on an invalid ciphertext, the caller receives its own unwritten buffer in place of the pseudorandom rejection key. DKEM-128 and DKEM-256 use a 256-bit SM3 call that does not allocate.

With a zero-filled caller buffer, the witness observed an all-zero shared secret from encapsulation and from decapsulation of an invalid ciphertext, both with return code 0; unfaulted controls returned nonzero keys. The returned value is not produced by the candidate: it is the caller's prior buffer contents, which are predictable only when the caller clears or reuses that buffer.

Extended on 2026-12-12: key generation expands the coins in place with `dke_hash_g`, a `void` wrapper around the contest `pseudoXOF` (`dkecpa.c:35–36`, `dke_hash.c:45–50`), at all three levels. When the helper's first allocation fails, rho in the public key is the raw DRNG coins and the noise seed σ is never written, so s and e come from stale stack. In 12 of 12 fresh processes per set `kem_keygen` returned 0 with the coins as rho, a working key pair and a secret other than the specified one. Between processes 31, 31 and 53 of the 32, 32 and 64 σ bytes varied (`build.sh` flags), so the DKEM-512 secret comes from at most 2^424 seeds (2^296 with the harness flags). At -128 and -256, σ held part of the secret `z`. No public value was found in σ and no search was run.

Reclassified from Medium to Low on 2026-11-23. The returned value is the caller's own buffer, which an attacker can predict only if the caller cleared or reused it.

### Reproducing

```sh
sh kem-13/reproduce_unwritten_kdf.sh
sh kem-13/reproduce_keygen_hash_g.sh
```

The witness builds reference DKEM-512 with `malloc` wrapped to fail the KDF's allocation once and checks the encapsulation and invalid-ciphertext decapsulation paths against unfaulted controls.

The second script fails the seed-expansion allocation of key generation in 12 fresh processes per set and requires rc 0, the coins in the public key and a working key pair with another secret, with unfaulted controls; about 3 seconds.

## kem-13-6: AVX2 matrix sampling reads past its stack buffer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: DKEM-128 and DKEM-256 optimized (AVX2) implementation; DKEM-512 and the reference implementation are not affected
Discovery: Trivial
Exploitation: About 2.5% of 128-level and 10% of 256-level matrix expansions read 4 bytes past a 504-byte stack buffer; the bytes do not affect the output; no disclosure shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #49](https://github.com/ngcc-dev/ngcc-harness/issues/49)

`DKE_gen_matrix` squeezes 504 bytes into a stack buffer (`random_sampling.c:1411`) and passes them to the AVX2 `rej_uniform` (`avx2/rejsample_avx2.c:166`). Its eight-candidate loop tests `pos + 12 <= buflen` but loads 16 bytes (`:241–242`). When at most 248 of the first 328 candidates are accepted, the loop runs at `pos = 492` and reads `buf[492..507]`. Only the first 12 loaded bytes reach the shuffle. This happens for 0.64% of polynomials, 2.5% of 2×2 matrices and 9.8% of 4×4 matrices. `kem_keygen`, `kem_enc` and the re-encryption in `kem_dec` each expand a matrix.

Built with the `build.sh` flags under GCC AddressSanitizer, DKEM-128 and DKEM-256 report this 4-byte stack overflow within 400 key generations. A copy with 16 spare bytes in `buf` is clean and produces the same public keys.

The tests `ctr <= len - 32` and `ctr <= len - 8` are unsigned. When a polynomial needs a second squeeze (0.83% of polynomials), the remaining `len` is below 32, the tests wrap, and up to 112 further values are stored past `len`. The AVX2 `poly` union is aligned to 256 bytes and occupies 768 bytes (`poly.h:14–17`), so these stores stay inside it and are not read. AddressSanitizer reported no write in 3,000 DKEM-128 round trips.

Fix: Test `pos + 16 <= buflen` in the eight-candidate loop, and `ctr + 32 <= len` and `ctr + 8 <= len` in both loops.

### Reproducing

```sh
sh kem-13/reproduce_avx2_rej_uniform.sh
```

For the 128- and 256-bit sets the script checks the cited lines and builds the DKE core of the optimized tree with AddressSanitizer. It runs 400 key generations and requires the 16-byte read past `buf`. A copy with a 16-byte larger `buf` must be clean and give the same public keys. It takes about 35 seconds.

## kem-13-7: DKEM-512 adds eight Montgomery products in 16 bits, so honest operations wrap far above the stated failure rate

Severity: High
Status: Proof gap
Layer: Implementation
Affected: DKEM-512, Reference_Implementation (scalar) and Optimized_Implementation (both the official `-DDKE_NTT512_PACKED` assembly build and the AVX2 intrinsic fallback); DKEM-128, DKEM-256, AArch64 NEON, and the official Cortex-M4 Plantard build are not affected
Discovery: Moderate
Exploitation: Under an independent uniform NTT-operand model, about one honest key generation in 2^63.7, one encapsulation in 2^63.4, and on average one decapsulation in 2^65.7 wraps (about 2^14.3 modelled secret-dependent decapsulation wraps in 2^80 queries; an unvalidated public key with coefficients 8149 raises the modelled encapsulation wrap rate to 2^-45.0); all tested single-slot wraps flip ~119 of 512 reconciled key bits (269/269 uninjected real-key wraps, 512/512 exhaustive single-slot KEM wraps) and cause silent failure with `kem_dec` returning 0; no natural wrap was observed in 2,000 honest round trips and no key recovery was attempted
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-21
Original source: [GitHub issue #324](https://github.com/ngcc-dev/ngcc-harness/issues/324)

In DKEM-512 (`DKE_Q = 7681`, `DKE_K = 4`, `DKE_N = 512`), `DKE_polyvec_basemul_acc_montgomery` adds `DKE_K = 4` degree-2 base-case products with `DKE_poly_add` in `int16_t` (`poly.c:33–38` in scalar; `avx2/poly_avx2.c:105` `_mm256_add_epi16` in AVX2) and calls `DKE_poly_reduce` only once at the end (`polyvec.c:91–99` in both `Reference_Implementation/DKEM-512` and `Optimized_Implementation/DKEM-512`). Because each base multiplication sums two signed Montgomery products per coefficient (`ntt.c:115–121`; `avx2-512p/basemul.S:53–80`), an accumulated odd coefficient sums eight Montgomery products before reduction. At all four call sites in `dkecpa.c`—`A · sA` (`:80`, 4 calls), `A^T · sB` (`:168`, 4 calls), `pA · sB` (`:175`, 1 call, since `DKE_unpackpk` unpacks `pA` to `[0, q)`), and `sA · pB` (`:200`, 1 call, with `sA` unpacked to `[0, q)`)—one operand lies in `[0, 7680]` and the other is Barrett-centered in `[-3840, 3840]`. Exhaustively over `[0, 7680] × [-3840, 3840]`, `DKE_montgomery_reduce(a · b)` reaches `±4284` (at `a = 7633, b = 3834`), so eight terms reach `±34,272 > 32,767` and wrap by `2^16 ≡ -4088 (mod 7681)` (34,272 gives `7141` instead of `3548`). Unlike `kem-13-3`, this defect affects the official `build.sh` packed-assembly AVX2 build (`-DDKE_NTT512_PACKED`).

Under an independent uniform NTT-operand model over `[0, 7680] × [-3840, 3840]`, exact discrete convolution of `DKE_montgomery_reduce` gives a modelled odd-coefficient wrap probability of `6.39 × 10^-23` (`2^-73.73`, with all 256 even coefficients adding `3.24 × 10^-25` = `2^-81.35`): modelled wrap rates of `2^-65.73` per call, `2^-63.73` per key generation (4 calls, permanently corrupting `pk`), `2^-63.41` per encapsulation (5 calls), and `2^-65.73` per decapsulation (`sA · pB`). Across 2,000 honest round trips in the official packed-assembly build (`5.12 × 10^6` distinct odd sums), all four sites observed exact `[0, 7680] × [-3840, 3840]` operands with `0/2000` natural wraps or failures and tail frequencies agreeing with the independent-operand model (`P(|S| ≥ 20,480)`: `5.46 × 10^-4` measured vs `5.20 × 10^-4` modelled; `P(|S| ≥ 24,576)`: `1.055 × 10^-5` vs `9.506 × 10^-6`). If an attacker supplies an unvalidated 13-bit public key (`DKE_poly_frombytes` masks `& 0x1FFF`), `a = 8149` reaches `±4317` per term (`±34,536` for eight terms) and raises the modelled encapsulation `pA · sB` wrap rate to `2^-45.0`.

A single-slot wrap causes a silent KEM failure with probability essentially 1. Algebraically, `int16_t` wrap at one odd NTT slot `2i+1` shifts that slot by `±65536 ≡ ∓4088 (mod 7681)` without affecting any other slot; `DKE_poly_invntt_tomont` (a negacyclic degree-2 NTT) spreads that impulse across all 256 odd time-domain coefficients of `kA` (or `pA`, `pB`, `kB`) with residues spanning `Z_7681`, flipping roughly half of those 256 reconciled bits in `cpa_ss` (`DKE_derive_ss`) so `coins = tag ^ cpa_ssA` mismatches and FO re-encryption implicitly rejects with `kem_dec` returning `0`. Empirically with zero fault injection across 10 real DKEM-512 keys (all 269 wrappable odd slots), modifying only one odd slot of an honest ciphertext `pB` in-range so unmodified `DKE_polyvec_basemul_acc_montgomery(&kA, &sA, &pB)` naturally wrapped caused `269/269` (`100%`) CPA reconciliation failures against exact 32-bit accumulation, flipping `102–134` of `512` key bits (mean `118.8`). Across all 256 odd NTT slots and both wrap signs (`±65536`, applied once at the target call with no FO re-encryption injection), single-slot wraps caused `512/512` (`100%`) silent KEM failures (`dec_rc_nz = 0`) at each of the four call sites (`kg:A*sA`, `enc:AT*sB`, `enc:pA*sB`, `dec:sA*pB`, versus `0/50` clean).

Table 1 (physical p. 22) states a DKEM-512 failure rate of `2^-167.0`, §3.4 (physical p. 28) and §5.2.5 (physical pp. 48–49) rely on at most `2^-87.0` expected failures across `2^80` queries, and Theorem 5.5 (physical pp. 40–42) carries the FO failure term `q_D(δ_Π + γ_Π)`. Because virtually every wrap causes a silent decapsulation failure, the modelled `2^-65.73` decapsulation wrap rate makes `q_D · δ_Π` exceed `1` near `2^65.7 < 2^80` queries (matching `kem-39-12`). Decapsulation wraps depend strongly on the static secret key `sA`: across 32 real keys, `16–38` odd pairs per key can wrap and the modelled per-key decapsulation wrap rate ranged from `2^-77.02` to `2^-62.49` (mean `2^-65.88`, a `23,756×` spread). No key-recovery attack is demonstrated.

Fix: Barrett-reduce after each `DKE_poly_add` inside `DKE_polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` before reducing once (matching the AArch64 NEON backend), in both `Reference_Implementation/DKEM-512` and `Optimized_Implementation/DKEM-512`.

### Reproducing

```sh
sh kem-13/reproduce_dkem512_acc_wrap.sh
```

The script checks the cited lines, builds `Reference_Implementation/DKEM-256` (negative control), `Reference_Implementation/DKEM-512`, and `Optimized_Implementation/DKEM-512` (official `-DDKE_NTT512_PACKED` flags) in a temporary directory, verifies the `(7633, 3834)` and `(8149, 3834)` wrap witnesses against `(1, 1)` and DKEM-256 controls, confirms `269/269` uninjected natural single-slot wrap CPA failures across 10 real keys (flipping `102–134` of `512` bits), checks operand ranges across 200 honest round trips, and confirms `512/512` silent CCA failures across all 256 odd slots and both wrap signs at every call site (`50/50` single-occurrence in reference) versus `0/50` clean.

## kem-13-8: DKEM-512 decapsulation wraps permit single-slot octuple recovery on one tested key; multi-slot attack cost remains unvalidated

Severity: Medium
Status: Lead
Layer: Implementation
Affected: DKEM-512 scalar Reference and x86-64 AVX2 Optimized implementations (shared with kem-13-7; Additional AArch64 NEON and ARMv7E-M Cortex-M4 use 32-bit accumulation and are not affected)
Discovery: Non-trivial
Exploitation: On one selected Reference key and odd slot, the witness executes a natural accumulator wrap and blinded four-observation rho = 0.12 recovery with one signed survivor and one completed deduplicated sign-blind union survivor; the rho = 0.025 control retains at least 214 candidates after 10 observations. No multi-slot key recovery, below-target attack, or aggregate online/offline query total is demonstrated
Credit: Freeman Slaughter <fslaughter@usf.edu>; sign-blind oracle, decoy-wrap, and offline grinding audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-31
Original source: Direct email (maintainer-approved exception 2026-12-31): Freeman Slaughter; cover 2026-12-31; individual report 2026-12-30

Reported directly to the evaluation team by Freeman Slaughter (cover dated 2026-12-31; individual report dated 2026-12-30), building on the `DKEM-512` 16-bit signed accumulation overflow in `kem-13-7`. In `DKEM-512` (`q = 7681`, `k = 4`, `n = 512`, `CBD(3)` secret distribution; `polyvec.c:91–99` calling `DKE_poly_add` in `poly.c:33–38` / `avx2/poly_avx2.c:105` before a single `DKE_poly_reduce` at `dkecpa.c:200`), each odd NTT index `2m + 1` (`0 ≤ m < 256`) of `sA · pB` sums eight signed Montgomery products

```text
S_m = sum_{j=0..3} [ mont(s_hat_{A,j}[2m] * p_hat_{B,j}[2m+1]) + mont(s_hat_{A,j}[2m+1] * p_hat_{B,j}[2m]) ]
```

where the octuple `(s_hat_{A,0..3}[2m], s_hat_{A,0..3}[2m+1]) ∈ [0, 7680]^8` consists of eight static secret NTT coefficients and the eight `p_hat_B` operands in `[-3840, 3840]` are attacker-selected in this witness. Single-term outputs span `[-4284, 4284]`, attained at `(7633, 3834)`. A floating eight-fold discrete-convolution estimate gives an unground wrap probability of `2^-73.73` per odd slot and `2^-65.73` per `basemul_acc` call; this is a numerical distribution estimate, not an exact integer certificate over the full `7681^16` secret/operand sample space. The witness separately executes a natural wrap in the unmodified Reference accumulator. The end-to-end implicit-rejection mismatch caused by such wraps is established in `kem-13-7`, not re-claimed as a new public-oracle recovery here.

Offline band grinding restricts all eight `p_hat_B` coordinates of one target slot-pair `m` to `B(ρ) = {b ∈ [-3840, 3840] : |b| ≥ ceil(3840(1 - ρ))}`. The repaired witness uses exact `unsigned __int128` slack-space dynamic-programming counts (sufficient for `|B|^8 ≤ 7681^8 < 2^104`), converting to floating point only for probability evaluation and conditional sampling. Its strictly blinded arc-consistency + branch-and-bound solver never reads the secret octuple until post-hoc scoring. On the single selected Reference key 0, slot `m = 127` (32/256 wrappable slot-pairs on that key):

- At **`ρ = 0.025`** (`|B| = 194`, estimated conditional wrap rate `2^-48.40`), 10 observations leave **`≥214` surviving octuples**; this is a solver-cap lower bound, not an exact plateau cardinality.
- At **`ρ = 0.12`** (`|B| = 922`, estimated conditional wrap rate `2^-50.08`), four observations leave **one signed survivor**, containing the post-hoc truth. Enumerating all `2^4` sign vectors gives raw sign-vector sum **1** and deduplicated candidate union **1**, with no solver-cap or union-cap overflow. Thus this particular tested case also has one completed sign-blind survivor; the witness does not generalize that uniqueness to other keys, slots, or observation counts.

This finding is **Medium / Lead / Implementation**, not a demonstrated below-target key recovery. The tested key and slot were selected post hoc; band-selected ciphertext preparation cost was not measured; background wraps from unpinned slots and public sign-blind FO disambiguation were not tested in a multi-slot campaign; and no aggregate online/offline query total or lattice-estimate transfer is claimed. The earlier multi-key `W = 10..11`, Core-SVP, and `2^88..2^104` offline figures are therefore not supported by this registered witness and are withdrawn from the finding. A full-scale reaction/recovery path remains a Lead requiring those experiments.

Fix: Same as `kem-13-7` — Barrett-reduce after each `DKE_poly_add` in `DKE_polyvec_basemul_acc_montgomery`, or accumulate in `int32_t` before reducing once (matching the AArch64 NEON backend), in both `Reference_Implementation/DKEM-512` and `Optimized_Implementation/DKEM-512`.

### Reproducing

```sh
sh kem-13/reproduce_dkem512_octuple_pinning_lead.sh
```

The standalone witness checks Reference and Optimized sources, compiles unmodified Reference `DKEM-512`, verifies the genuine key's NTT-to-`CBD(3)` inversion and a natural odd-slot accumulator wrap, prints the floating discrete-convolution wrap estimate, and runs the exact-integer-DP/blinded solver on one selected key and slot. It reports narrow-band `≥214` survivors and the wide-band signed result plus raw-versus-deduplicated sign-blind union with completeness flags. It performs no multi-slot campaign, Core-SVP calculation, or aggregate offline-cost estimate.

## kem-13-9: `DKE_CCA_enc_derand` discards `dke_xof` allocation failure across all twelve trees, encrypting under uninitialized stack coins

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve submitted DKEM trees (`Reference_Implementation`, `Optimized_Implementation`, `Additional_Implementation/AArch64_NEON`, and `Additional_Implementation/Cortex-M4` across `DKEM-128`, `-256`, and `-512`; all twelve audited by source, Reference `DKEM-128` and `DKEM-512` executed on x86-64)
Discovery: Trivial
Exploitation: If one fixed-size allocation inside contest `auxfunc.c:pseudoXOF` fails during `DKE_CCA_enc_derand`, `kem_enc` returns 0 encrypting fresh secret `m` under uninitialized stack coins `r` while honest `kem_dec` implicitly rejects (`ss_enc != ss_dec`), and `kem_dec` FO re-encryption on a valid ciphertext falsely triggers implicit rejection with return code 0; no public-data key recovery is demonstrated (`Q1 = No` on the reviewed paths)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; Additional AArch64_NEON and Cortex-M4 twelve-tree scope audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #613](https://github.com/ngcc-dev/ngcc-harness/issues/613)

Across all twelve submitted `Implementations/` trees (`Reference_Implementation`, `Optimized_Implementation`, `Additional_Implementation/AArch64_NEON`, and `Additional_Implementation/Cortex-M4` for `DKEM-128`, `-256`, and `-512`, expanding issue #613's three Reference trees to the three Optimized and six Additional trees), `dkecca.c` is byte-identical. In the default `DKE_HASH == 0` SM3/ICCS build, `dke_xof` (`dke_hash.c:18–23`) returns the `int` status of contest `auxfunc.c:pseudoXOF` (`MEMORY_ALLOCATION_FAILED = -2` when either fixed-size buffer allocation fails without writing `output`), yet `DKE_CCA_enc_derand` (`dkecca.c:63–64`) discards `dke_xof`'s return value and passes the uninitialized stack array `uint8_t r[DKE_SEEDBYTES + DKE_N / 8]` (`:53`) directly into `DKE_CPA_enc_derand(ct, cpa_ss, pk, r)` (`:67`). Both `kem_enc` (via `DKE_CCA_enc_derand`) and `kem_dec` (via FO re-encryption at `dkecca.c:103`) reach this call at all three security levels (`128`, `256`, and `512`).

Separating the all-12-tree source audit from x86-64 runtime verification, building `Reference_Implementation/DKEM-128` and `Reference_Implementation/DKEM-512` with `-Wl,--wrap=malloc,--wrap=dke_xof` confirms at both levels:
- **`kem_enc` fault:** `dke_xof` returns `-2`, `kem_enc` still returns `0` (`ct` varies with `0x00` vs `0xA5` stack contents in `r` while `ss_enc = KDF(cpa_ss)` uses fresh secret `coins`), and unfaulted `kem_dec` re-expands the true `r` and implicitly rejects (`rcd = 0`, `agree = 0`).
- **`kem_dec` FO re-encryption fault:** on an honest valid ciphertext, `dke_xof` returns `-2` during re-encryption, `ctA != ct`, and `kem_dec` returns `0` with the implicit-rejection key instead of the shared secret (`agree = 0`).

This finding complements `kem-13-5` (`dke_kem_kdf` at `DKEM-512` and `dke_hash_g` in `kem_keygen`). Unlike `ADKEX` (`kex-01-9`, where the initiator KEX wrapper left a public seed on the stack overlapping `r`), standalone `kem-13` review did not demonstrate public-data stack overlap or key recovery and keeps `coins` secret on the reviewed paths (`Q1 = No`, fixed-size contest `auxfunc.c` allocation), so severity is Low.

Fix: Change `DKE_CCA_enc_derand` and `DKE_CCA_dec` to return `int`, check `if (dke_xof(...) != 0)` at `dkecca.c:63`, zeroize local buffers, and propagate nonzero error codes through `kem_enc` and `kem_dec`.

### Reproducing

```sh
sh kem-13/reproduce_enc_derand_xof_oom.sh
```

The standalone witness verifies byte-identity of `dkecca.c` and the unchecked `int dke_xof` call at `dkecca.c:63` across all 12 Reference, Optimized, AArch64_NEON, and Cortex-M4 trees by source, then builds and executes `Reference_Implementation/DKEM-128` and `Reference_Implementation/DKEM-512` on x86-64 under `malloc` fault injection in `kem_enc` (checking stack dependence and `agree = 0`) and `kem_dec` FO re-encryption against unfaulted controls.
