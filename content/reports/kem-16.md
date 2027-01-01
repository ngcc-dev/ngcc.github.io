<!-- synchronized report: kem-16/report.md -->
Candidate: HARE
Family: Code-based (quasi-cyclic)
Archive: [HARE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/HARE.zip) (SHA-256: `718bb70eee268550fcef2a82e8eb9879c51ecfdbaefd6bfe2157e7639ffc8557`)

## kem-16-1: Headline DFR values lack a reproducible HARE calculation

Severity: Medium
Status: Proof gap
Layer: Design
Affected: HARE-128 and HARE-256 specification (HARE-2 and HARE-5)
Discovery: Moderate
Exploitation: Proof gap; no excessive failure rate or practical attack demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, Institute of Information Engineering, Chinese Academy of Sciences, with Anthropic Claude Opus 5.5 assistance
Date: 2026-09-29
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/I3GOGQ7HXLFUKK5E3I562VHM3VAGNSJ6/)
Follow-up source: [HARE team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UKYU4SCJIR64WIH4OLJ25WJDP3IE7MPO/)

HARE's Table 2 claims decryption-failure probabilities below `2^-130` and `2^-258` for its submitted 128- and 256-bit sets. These two claims use the refined dependent-coordinate Model 2 in §6. The cited [Bitzer et al. artifact](https://gitlab.com/HQCCiphertextCompression/hqc-with-ciphertext-compression) implements Model 2 for HQC, but the archived HARE package provides no adaptation that produces HARE's convolution distribution and combined error/erasure failure count.

An independent implementation of the simpler Model 1 from §§5.1–5.3 gives `2^-121.4485` and `2^-239.2123`. These are short of Table 2's advertised bounds by about 8.6 and 18.8 bits, and short of the 128- and 256-bit security levels by about 6.6 and 16.8 bits. As a control, the same calculation reproduces Table 2's Model-1 figures for HARE-384 and HARE-512: `2^-384.9304` and `2^-519.4516`.

The code package's `PARAMETER_MANIFEST.tsv` also labels HARE-256's `<2^-258` value as “Model-1,” contradicting both the PDF's Model-2 label and the direct Model-1 recomputation. This appears to be a metadata error rather than evidence for either bound.

This does not show that HARE's true failure probability exceeds its target: Model 1 is a conservative upper bound, and Model 2 may be correct. It shows that the headline sets depend on a tighter candidate-specific numerical calculation for which no checkable artifact was submitted. Publishing that implementation and its inputs, or selecting parameters that meet the target under the conservative calculation, would close the gap.

### Reproducing

Run the standard-library implementation of specification §§5.1–5.3:

```sh
python3 kem-16/reproduce_model1_dfr.py
```

It recomputes all four values above and checks the two specification-published Model-1 controls before printing `CONFIRMED`.

### Proposed fixes

The team has published a [revised Model-2 evaluator](https://pqc-hare.info/downloads/hare-dfr-python-2026-10-09.zip). Its README lists HARE-1, -3 and -5; it does not list the affected HARE-2. The revised calculation is recorded without evaluating it, and the frozen submission remains the target.

## kem-16-2: Same-key multi-instance decoding misses three HARE targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: HARE-256, HARE-384 and HARE-512 (HARE-5, HARE-7 and HARE-9)
Discovery: Moderate
Exploitation: About 2^255.44 work after 2^72 ciphertexts, 2^383.18 after 2^64, or 2^511.70 after 2^75
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-03
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5M6UUTE7ZUSDW7XRVMLAMZGNU55A4IYT/)
Follow-up source: [HARE team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/UKYU4SCJIR64WIH4OLJ25WJDP3IE7MPO/)

Additional reference: [May and Sá Diogo, ePrint 2026/517](https://eprint.iacr.org/2026/517)

Each HARE ciphertext exposes the uncompressed syndrome `u = r1 + h*r2`, where `h` is fixed by the public key and both errors have weight `wr` (Algorithm 4, physical p. 10; `_shared/hare_core/ref/hqc.c`). From `Q` ciphertexts and their public cyclic shifts, an attacker obtains `nQ` targets for one same-code Decoding-One-Out-of-Many search. Recovering one error pair decodes that ciphertext's message and derives its session key.

The pinned heuristic estimator gives the following first below-target points: HARE-256 at `Q=2^72`, time `2^255.440` and memory `2^103.356`; HARE-384 at `Q=2^64`, time `2^383.175` and memory `2^97.358`; HARE-512 at `Q=2^75`, time `2^511.699` and memory `2^109.820`. HARE-128 remains above its target at the `2^80` evaluation ceiling.

Further extension to Xiong and Wang's analysis: using the conservative ordinary code dimension `n`, rather than `n-2`, preserves all three crossings. Checking every observation exponent also moves HARE-512's first crossing from the reported grid point `2^76` to `2^75`; the preceding costs are `2^256.300`, `2^384.046` and `2^512.163`.

These passive attacks need no decapsulation oracle and stay within the `2^80` evaluation ceiling, but their first-crossing margins are only 0.56, 0.82 and 0.30 bits and the estimates require `2^97`–`2^110` bits of memory. The crossings use one pinned heuristic DS-DOOM estimator; alternate operation-count or memory-cost conventions could close these sub-bit margins. We reproduced the estimator calculations and the public ciphertext-to-session-key mapping; we did not execute the full decoding searches.

The team notes that this multi-ciphertext setting differs from the IND-CCA2 analysis in its submission and will examine its practical implications. The classification here concerns the stated NGCC evaluation budget, not an IND-CCA2 proof claim; no revised analysis has been evaluated.

### Reproducing

```sh
python3 kem-16/reproduce_multi_instance.py
make -C kem-16 reproduce-multi-instance
```

The first command requires NumPy and SciPy, hash-pins the estimator and checks each target crossing; set `NGCC_ESTIMATOR_PYTHON` to a suitable Python executable if they are not available to `python3`. The native witness links the submitted code and validates syndrome formation, rotations, decoded-message recovery, session-key recovery and a wrong-output control on all four shipped sets.

## kem-16-3: A failed allocation in HARE's symmetric wrappers returns success with a publicly computable key pair or an all-zero key

Severity: High
Status: Confirmed
Layer: Implementation
Affected: HARE-128, HARE-256, HARE-384 and HARE-512, reference and optimized x86 implementations; the ARM SVE trees compile the same `_shared/hare_core/common` files (by source)
Discovery: Moderate
Exploitation: If one fixed-size allocation fails in key generation, `kem_keygen` returns 0 with a working key pair whose decapsulation key anyone can compute, so every session sent to it is readable; in encapsulation, `kem_enc` returns 0 with `K = 0`; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #95](https://github.com/ngcc-dev/ngcc-harness/issues/95)

HARE's wrappers in `_shared/hare_core/common/symmetric_api_pkc.c` return `void`. `xof_get_bytes`, `hash_i` and `hash_g` allocate framing buffers (`:118–119`, `:179`, `:207`) and write zeros to their output when an allocation fails or the contest `pseudoXOF` reports an error (`:120–138`, `:180–193`, `:208–221`). `crypto_kem_keypair` and `crypto_kem_enc` return 0 unconditionally (`common/kem.c:83`, `:151`). Algorithms 6 and 3 (physical pp. 10, 9) derive `seed_PKE` and the PKE seeds from a fresh `seed_KEM`; one failed allocation gives instead:

- `xof_get_bytes(seed_PKE)` (`kem.c:55`): `seed_PKE = 0`, so the key pair is HARE-PKE.KeyGen(0);
- `hash_i` in `hqc_pke_keygen` (`ref/hqc.c:44`): both PKE seeds are zero, and the stored `dk_PKE` is `0^SEED_BYTES`;
- `hash_g` in encapsulation (`kem.c:122`): `K = 0` and `θ = 0`.

Failing HARE's own framing allocation in the first two cases made two key generations from different DRBG seeds return the same public key, at all four levels in both trees. A key built from public data only (`pk` with KeyGen(0)'s `dk_PKE`, or with `dk_PKE = 0`) decapsulated an honest sender's key, and the owner's round trip still worked. Failing the helper's first `pseudoXOF` buffer instead gave the same key pair. The `hash_g` fault returned 0 with an all-zero key, which the receiver rejects. Unfaulted controls showed none of this.

The failing allocations are HARE's own and fixed in size (`SEED_BYTES + 1` and `3·SEED_BYTES + 1` bytes), so the attacker does not choose when they fail. The key-generation result, however, exposes a long-term key for good: it is one constant per level, recognisable from its public key. Hence High; the encapsulation path alone would be Medium.

Fix: Return a status from the wrappers through `hqc_pke_keygen`, `crypto_kem_keypair` and `crypto_kem_enc`, and clear the outputs on failure.

### Reproducing

```sh
sh kem-16/reproduce_keygen_alloc_failure.sh
```

The witness checks the cited lines, builds the reference sets with the CMake reference flags and the optimized sets with its x86 flags, and fails one allocation inside a chosen wrapper call. Each faulted key generation must let the public-data key decapsulate, and no unfaulted control may. It takes about 30 seconds.

## kem-16-4: The API wrapper returns a decapsulation-failure code on implicit rejection

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: HARE-128, -256, -384 and -512; the `kem_dec` wrapper of all twelve reference, optimized and additional (ARM SVE) trees
Discovery: Trivial
Exploitation: Ciphertext-validity oracle through the public return value; no standalone IND-CCA break demonstrated
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XMXJFNDJKZ2TPGOYGAL3BMXVQFF6JOBE/)

HARE-KEM uses the HHK transform with implicit rejection (§3.5, physical p. 9). HARE-KEM.Decaps computes K̄ ← J(H(ek_KEM) ∥ σ ∥ c_KEM), replaces K′ by K̄ when decoding fails or the re-encryption differs, and returns K′ with no failure output (Algorithm 8 lines 10–14, physical p. 11). The shared core does this with a constant-time select (`_shared/hare_core/common/kem.c:207–213`) and then returns `compare_fail ? -1 : 0` (`:251`). The API_PKC `kem_dec` of every tree returns that value (`KEM_AlgorithmInstance.c:98`), as its comment states (`:82–84`). The core's `crypto_kem_dec` (`kem.c:265–268`), which always returns 0, is not used by the API.

A modified ciphertext of the correct size therefore reports its invalidity through the return value. At all four reference sets, a one-bit change to an honest ciphertext made `kem_dec` return −1 after writing a deterministic key that differs from the encapsulated one and equals the output of `crypto_kem_dec`; two honest ciphertexts returned 0 with their encapsulated keys.

The ICCS template asks `kem_dec` to return −1 when decapsulation is unsuccessful, and the HARE comments give that as the reason (`kem.c:261–263`). Explicit-rejection transforms can be secure, so the status alone is not an IND-CCA break; the finding is that the submitted API exposes the branch that the specified transform keeps implicit.

Fix: Return 0 after every decapsulation of a correctly sized ciphertext and reserve negative codes for API errors.

### Reproducing

```sh
sh kem-16/reproduce_rejection_status.sh
```

The script checks the return statement in the shared core and the call in all twelve wrappers, builds the four reference sets with the CMake reference flags, and decapsulates an honest ciphertext, a second honest ciphertext and the first with one bit flipped. It takes about 7 seconds.

## kem-16-5: `hqc_pke_encrypt()` samples `(r2, e, r1)` instead of Algorithm 4's specified order `(e, r1, r2)`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All twelve submitted HARE trees ({Reference,Optimized}_Implementation/HARE-{128,256,384,512}/kr and Additional_Implementation/HARE-{128,256,384,512}/kr-arm-sve, all compiling shared _shared/hare_core/ref/hqc.c)
Discovery: Trivial
Exploitation: Pure deterministic FO interoperability defect with no standalone security break; ciphertexts produced using Algorithm 4's (e, r1, r2) order on the single stateful ctx_theta stream PKE-decrypt cleanly to the exact message m (80/80 across all eight Reference and Optimized x86 builds) yet are rejected 100% of the time (0/80 shared-secret match, outputting K_bar) by unmodified kem_dec FO re-encryption (vs 80/80 match for the code's (r2, e, r1) order)
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively in kem-16/pseudocode.md; all-12-tree shared-source audit, Optimized AVX2 verification, PKE-decrypt preservation and K_bar confirmation); independently reported with Reference verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-22
Original source: [GitHub issue #372](https://github.com/ngcc-dev/ngcc-harness/issues/372)

Algorithm 4 (`PKE.Encrypt(ek_PKE, m, θ)`, `kem-16-spec.pdf`, 22 pp., physical = printed; p. 10, lines 5–8) initializes one stateful XOF stream `ctx_θ ← XOF.Init(θ)` and draws the three fixed-weight error vectors sequentially in the order `e` (line 6, weight `w_e`), `r_1` (line 7, weight `w_r`), and `r_2` (line 8, weight `w_r`). HARE-KEM invokes `PKE.Encrypt` deterministically during both `HARE-KEM.Encaps` (Algorithm 7, p. 10) and Fujisaki–Okamoto re-encryption in `HARE-KEM.Decaps` (Algorithm 8, p. 11). While §3.3 (p. 9) defers byte-level `XOF` and `SampleFixedWeightVec` details to the ICCS/HQC interface, Algorithm 4 normatively fixes the single `ctx_θ` context and `(e, r_1, r_2)` draw order. Across all twelve submitted HARE trees — Reference (`HARE-{128,256,384,512}/kr`), Optimized x86 (`HARE-{128,256,384,512}/kr`), and Additional ARM SVE (`HARE-{128,256,384,512}/kr-arm-sve`) — there is a single `hqc.c` compiled by every target (`_shared/hare_core/ref/hqc.c`, retained for all `CORE_KIND` branches in `cmake/HareAddInstance.cmake`). In `hqc_pke_encrypt()` (`_shared/hare_core/ref/hqc.c:109–117`), after `xof_init(&theta_xof_ctx, theta, SEED_BYTES)` (`:109`), the code instead draws `r2` (`:115`, `PARAM_OMEGA_R`), `e` (`:116`, `PARAM_OMEGA_E`), and `r1` (`:117`, `PARAM_OMEGA_R`). As a clean control in the same file, `hqc_pke_keygen()` (`:47–49`) samples `(y, x)` in the exact order of Algorithm 3 (p. 9). Because `w_e ≠ w_r` on all four parameter sets (`79/145`, `131/224`, `193/361`, `259/449`) and the three draws advance one stateful stream, the two orders produce completely different `(e, r_1, r_2)` triples and ciphertexts. This deviation was first noted qualitatively in `kem-16/pseudocode.md` (`Discrepancies (a)`).

Because the three error vectors are independent draws from a pseudorandom stream and `hqc_pke_encrypt()` is used identically in encapsulation and decapsulation, permuting the draw order causes no standalone security break and the submitted package is internally consistent. However, it breaks deterministic FO interoperability with any Algorithm 4-compliant peer. Across all eight x86 builds (all four Reference and all four Optimized AVX2 parameter sets, 10 deterministic trials per build, 80 trials total), Reference and Optimized outputs match byte-for-byte on all four sets; both baseline `kem_enc` and a `(r2, e, r1)` control produce 80/80 byte-identical ciphertexts accepted by unmodified `kem_dec` (80/80 return 0 with matching shared secret `K`). Ciphertexts produced using Algorithm 4's `(e, r1, r2)` order differ from `kem_enc` on 80/80 trials and PKE-decrypt cleanly via unmodified `hqc_pke_decrypt()` to the exact message `m` on 80/80 trials (and self-agree 80/80 under Algorithm 4 FO re-encryption), yet fail FO re-encryption in unmodified `kem_dec` on 80/80 trials: **0/80 (0%)** match `K`, with 80/80 returning `−1` and outputting the exact implicit-rejection key `K̄ = J(H(ek) ∥ σ ∥ c)`.

Fix: Either reorder `_shared/hare_core/ref/hqc.c:115–117` to sample `e`, `r1`, `r2` matching Algorithm 4 (and regenerate the KATs), or update Algorithm 4 lines 6–8 to specify `(r_2, e, r_1)`.

### Reproducing

```sh
sh kem-16/reproduce_encrypt_sample_order.sh
```

The script checks Algorithm 4, all twelve trees' `parameters.h` (`w_e ≠ w_r`), the shared `_shared/hare_core/ref/hqc.c` (`hqc_pke_keygen` control and `hqc_pke_encrypt:109–117`), and `cmake/HareAddInstance.cmake` (when present), then builds all four Reference and four Optimized AVX2 sets directly from `kem-16/Implementations and Test_Vectors/Implementations/` into a temporary directory and runs 10 trials per build (80 total) checking baseline, `(r2, e, r1)` control, `Ref == Opt`, and Algorithm 4 `(e, r1, r2)` PKE-decrypt preservation (`80/80`), FO rejection (`0/80` match), and exact `K̄` confirmation (`80/80`). It takes about 14 seconds.

## kem-16-6: Shared `set_bit_u8_buf` compiles to secret-dependent branches in submitted Optimized GCC `-O3` builds

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: All four Optimized x86 instances (`Optimized_Implementation/HARE-{128,256,384,512}/kr`, default GCC `-O3` in submitted CMake) and all four Additional ARM SVE instances (`Additional_Implementation/HARE-{128,256,384,512}/kr-arm-sve`, `-O3` in CMake by source), all compiling shared `_shared/hare_core/ref/parsing.c`; Reference `-O2` builds, GCC `-Os`, and Clang `-O2`/`-O3`/`-Os` emit branchless code
Discovery: Moderate
Exploitation: Under the submitted Optimized x86 GCC `-O3` flags, `hqc_c_kem_to_string` branches once per re-encrypted payload bit (`16,470` / `41,680` / `84,282` / `139,852` Valgrind errors standalone; `17,818`–`17,830` in full `HARE-128` `kem_dec` vs `0` untainted; exact `-1 Ir/bit` Callgrind slope `362,843 -> 346,372`) on secret FO re-encryption bits (`m_tilde`, `v2`) during decapsulation; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (submitted CMake Optimized `-O3` default build scope established during audit verification)
Date: 2026-12-26
Original source: [GitHub issue #440](https://github.com/ngcc-dev/ngcc-harness/issues/440)

`_shared/hare_core/ref/parsing.c` is the sole `parsing.c` across all twelve HARE trees. Its helper `set_bit_u8_buf()` (`parsing.c:30–37`) branches with `if (bit)` at `:32` and is called inside `hqc_c_kem_to_string()` (`:84–100`) for all `PARAM_NM` bits of `c_kem->c_pke.m_tilde` (`:90–92`, call at `:91`) and all `PARAM_NV2` bits of `c_kem->c_pke.v2` (`:94–96`, call at `:95`). (Sibling `set_bit_u64_vec` at `:17–24` uses the same `if (bit)` pattern, currently reached only on public ciphertext bytes in `hqc_c_kem_from_string`.) During decapsulation (`_shared/hare_core/common/kem.c:202–204`), `crypto_kem_dec_status` re-encrypts the recovered message `m_prime` under `theta_prime` and calls `hqc_c_kem_to_string(c_kem_prime, &c_kem_prime_t)` (`:204`) before implicit-rejection selection (`:207–213`). On malformed or chosen ciphertexts, `m_prime`, `m_tilde` and `v2` are secret. Sibling `_shared/hare_core/ref/compression_kr.c:63–71` (`set_bit64`) explicitly writes a branchless mask (`bit_mask = 0ULL - (uint64_t)(bit & 1u)`) with a comment noting branchless FO re-encryption intent, confirming `set_bit_u8_buf` was an unintended omission.

Although the original issue treated `-O3` as non-default, inspecting the submitted CMake build system (`CMakeLists.txt:10`, `cmake/HareAddInstance.cmake:36–74,126`, `cmake/HareCompilerOptions.cmake:4–57`) shows that `HareAddInstance.cmake` removes only `vector.c`, `gf.c`, `gf2x.c`, `reed_muller.c` and `reed_solomon.c` from `ref_src` for `X86` and `ARM_SVE` targets — retaining `ref/parsing.c` in all twelve HARE targets — while `HareCompilerOptions.cmake:8–21` compiles all four Optimized x86 instances (enabled by default via `HARE_ENABLE_X86 ON`) with `-O3 -march=x86-64 -mavx2 -mpclmul -fomit-frame-pointer -std=c99` and all four Additional ARM SVE instances with `-O3`. Only the four Reference targets build with `-O2` (`:4–6`).

Under GCC 15.2 with `-O3` (including the exact shipped Optimized x86 CMake flags), `set_bit_u8_buf` is inlined into `hqc_c_kem_to_string` with `6` conditional jumps (`bt; jb` / `bt; jae`) and `0` `cmov` instructions (`-O0` and `-O1` also branch), whereas GCC `-O2` (shipped Reference CMake), GCC `-Os`, and Clang 21.1.8 (`-O2`, `-O3`, shipped Optimized `-O3`, `-Os`) lower `if (bit)` branchlessly (`cmov` or masked ops, `0` Valgrind errors). Under Valgrind 3.26.0 Memcheck (`ctgrind`, tainting only `m_tilde` and `v2`), standalone `hqc_c_kem_to_string` compiled with shipped Optimized x86 GCC `-O3` flags reports `0` untainted control errors across all four sets and exact per-bit counts of `16,470` (`HARE-128`: `16,441 + 29`), `41,680` (`HARE-256`: `41,656 + 24`), `84,282` (`HARE-384`: `84,255 + 27`) and `139,852` (`HARE-512`: `139,810 + 42`) errors at `parsing.c:32`, versus `0` for GCC `-O2`, GCC `-Os`, Clang `-O3` and a 3-line branchless patch. In full end-to-end `HARE-128` Optimized `kem_dec` on a 1-bit-flipped ciphertext (tainting only `dk_pke` in `sk`), the untainted control yields `0` errors while the tainted run reports `17,818`–`17,830` errors (varying slightly with seed-dependent `vect_generate_random_support1` iterations), directly hitting `set_bit_u8_buf` (`parsing.c:32`) at both `:91` and `:95`. Callgrind `Ir` of `HARE-128` `hqc_c_kem_to_string` on all-`0x00`, `0x55` and all-`0xFF` payloads shows an exact `-1 Ir/bit` slope under unmodified shipped Optimized GCC `-O3` (`362,843` / `354,606` / `346,372`, drop `16,471` across `16,470` bits), which vanishes to constant `346,418 / 346,418 / 346,418` with a 3-line branchless `set_bit_u8_buf` matching `compression_kr.c:63–71` (and constant `395,785` under Reference GCC `-O2` and `365,606` under Optimized Clang `-O3`).

Because no physical timing channel or key recovery is demonstrated and the repair is a 3-line local mask, the severity is Low.

Fix: Replace the `if (bit)` branch in `set_bit_u8_buf` (`_shared/hare_core/ref/parsing.c:30–37`, and defensively `set_bit_u64_vec` at `:17–24`) with a branchless mask matching `set_bit64` in `_shared/hare_core/ref/compression_kr.c:63–71`.

### Reproducing

```sh
sh kem-16/reproduce_opt_parsing_branch_leak.sh
```

The standalone shell witness checks `_shared/hare_core/ref/parsing.c`, `common/kem.c`, `ref/compression_kr.c`, and (when present) the CMake build files; disassembles `HARE-128` `hqc_c_kem_to_string` across shipped Optimized GCC `-O3`, Reference GCC `-O2`, GCC `-Os`, x86-64 Clang `-O3`, and a 3-line branchless patched copy; verifies exact standalone Valgrind Memcheck counts (`16,470` / `41,680` / `84,282` / `139,852` vs `0` controls) across all four parameter sets; confirms the exact `-1 Ir/bit` Callgrind slope (`362,843 -> 346,372` vs constant `346,418` patched); and runs end-to-end `HARE-128` Optimized `kem_dec` under Valgrind confirming hits at `parsing.c:32` via `:91` and `:95`. It takes about 5 seconds.

## kem-16-7: Theorem 8's 3-QCSD-to-UQCSD reduction destroys quasi-cyclic structure, multiplies HP instead of HP^-1, and yields a non-integer weight at HARE-512

Severity: Low
Status: Proof gap
Layer: Design
Affected: HARE specification (kem-16-spec.pdf §7.1 Theorem 8 and Proof, pp. 15–16) across HARE-128, HARE-256, HARE-384, and HARE-512
Discovery: Moderate
Exploitation: Proof gap in an auxiliary reduction theorem; Theorems 9–10 (§7.3, pp. 16–19) and Table 4 (§7.3.3, p. 20) reduce IND-CPA and IND-CCA2 directly to 2-DQCSD-P and 3-DUQCSD-PT without invoking Theorem 8, and no new cryptanalytic attack follows
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #563](https://github.com/ngcc-dev/ngcc-harness/issues/563)

In `kem-16-spec.pdf` §7.1 (pp. 15–16), Theorem 8 claims that an adversary `A` solving `UQCSD(n, w_0, w_1)` with advantage `ε` yields `A'` solving balanced `3-QCSD(n, (2 w_0 + w_1)/3)` with advantage `ε' = (C(n, w_0)^2 C(n, w_1) / C(3n, 2 w_0 + w_1)) ε` by sampling a uniformly random `3n × 3n` binary permutation matrix `P ∈ F_2^{3n × 3n}`, invoking `A` on `(H P, s)`, and setting `e' ← P e`. The reduction fails at three independent steps:

1. **Destruction of quasi-cyclic systematic structure:** `3-QCSD` and `UQCSD` (Definitions 9, 10, and 13, pp. 15–16) are quasi-cyclic syndrome-decoding problems over systematic double-circulant parity-check matrices `[I_n, 0, rot(h_1); 0, I_n, rot(h_2)]`. Multiplying on the right by a uniformly random `3n × 3n` permutation matrix `P ∈ S_{3n}` destroys both the systematic `[I_{2n} | ·]` prefix and circulant block structure with overwhelming probability (`>= 1 - 3! n^3 / (3n)!`, `1,000/1,000` trials even at `n = 7`), producing a general unstructured `[3n, 2n]` instance outside `A`'s input distribution. Conversely, any permutation preserving triple-circulant block structure (`S_3` block permutations with cyclic shifts in `(Z/nZ)^3`) preserves the unordered triple of block weights `{w_H(e_0), w_H(e_1), w_H(e_2)}` and can never map a balanced `(w, w, w)` witness to `(w_0, w_1, w_0)` when `w_0 != w_1`.
2. **Inverted matrix multiplication and omitted output unpermutation:** For `H e = s` and `e' = P e`, the preserved syndrome equation is `(H P^-1) e' = H e = s`, whereas Theorem 8 passes `H P` (`(H P)(P e) = H P^2 e != s` whenever `P^2 e != e`, failing on `> 98%` of random trials at `n = 7`) and omits applying `P^-1` (`= P^T`) to `A`'s output to recover `e`.
3. **Non-integer target weight at `HARE-512` and `Pr(B)` looseness:** Across all 12 shipped `parameters.h` trees, `HARE-512` (`HARE-9`, `n = 173,981`) sets `w_0 = 259, w_1 = 449`, so `(2 w_0 + w_1)/3 = 967/3` is not an integer (`967 ≡ 1 mod 3`); moreover, even for unstructured syndrome decoding, `Pr(B) = C(n, w_0)^2 C(n, w_1) / C(3n, 2 w_0 + w_1)` loses `28.17`, `33.64`, `61.42`, and `61.43` bits across `HARE-128`, `-256`, `-384`, and `-512`.

Rated `Low / Proof gap / Design` because HARE's main `IND-CPA` and `IND-CCA2` reductions (§7.3 Theorems 9–10, pp. 16–19) and concrete ISD security table (§7.3.3 Table 4, p. 20) assume `2-DQCSD-P` and `3-DUQCSD-PT` directly without invoking Theorem 8.

Fix: Remove Theorem 8 or restate it strictly for unstructured syndrome decoding using `(H P^-1, s)` and `e = P^-1 e'` when `3 | (2 w_0 + w_1)`, keeping `3-DUQCSD-PT` as a direct assumption for HARE.

### Reproducing

```sh
python3 kem-16/reproduce_thm8_3qcsd_reduction_gap.py
```

The standalone script checks all 12 Reference, Optimized, and Additional `parameters.h` files (and verifies PDF/Markdown anchors when present), confirms `1,000/1,000` QC destruction and `H P` vs `H P^-1` syndrome preservation on a toy `3-QCSD` instance, and verifies `967 mod 3 = 1` at `HARE-512` and the `28.17`–`61.43`-bit `Pr(B)` factors (< 1 second).

## kem-16-8: Decapsulation re-expands static secret dk_pke via variable-time vect_generate_random_support1 across all twelve trees

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All twelve submitted HARE trees (`{Reference,Optimized}_Implementation/HARE-{128,256,384,512}/kr` and `Additional_Implementation/HARE-{128,256,384,512}/kr-arm-sve`), via `_shared/hare_core/{ref,x86_64/avx256,aarch64/sve}/vector.c`; runtime verification covers x86-64 Reference and Optimized AVX2 builds while ARM SVE is verified by source audit
Discovery: Trivial
Exploitation: Key-dependent XOF block-refill rate (`20.07%`–`74.48%` analytical probability of `>= 1` extra `xof_get_bytes` call) and secret-dependent rejection and duplicate-check branches on the long-term secret seed `dk_pke` during every `kem_dec` call regardless of ciphertext validity; no key-recovery attack demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #594](https://github.com/ngcc-dev/ngcc-harness/issues/594)

On every decapsulation, `kem_dec` calls `crypto_kem_dec_status` (`_shared/hare_core/common/kem.c:194`) -> `hqc_pke_decrypt` (`_shared/hare_core/ref/hqc.c:185`) -> `hqc_dk_pke_from_string` (`_shared/hare_core/ref/parsing.c:53–56`), which re-expands the static secret vector `y` from the stored seed `dk_pke = sk + PUBLIC_KEY_BYTES` via `vect_sample_fixed_weight1` -> `vect_generate_random_support1`. Across all three backends — `_shared/hare_core/ref/vector.c:66–95` (4 Reference trees), `_shared/hare_core/x86_64/avx256/vector.c:71–100` (4 Optimized x86 trees), and `_shared/hare_core/aarch64/sve/vector.c:42–68` (4 Additional ARM SVE trees, audited in source because ARM SVE binaries cannot execute on an x86-64 host) — `vect_generate_random_support1` buffers exactly `3 * weight` random bytes per `xof_get_bytes` call and loops with a secret-dependent rejection branch (`while (support[i] >= UTILS_REJECTION_THRESHOLD)`) and duplicate retry (`if (support[k] == support[i]) inc = 0; i += inc;`).

Because a single buffer holds exactly `w` 24-bit draws, even one threshold rejection or duplicate index forces a second `xof_get_bytes` squeeze. Exact analytical probabilities of `>= 1` extra `xof_get_bytes` refill on `dk_pke` are `20.07%` (`HARE-128`, `N = 20,899, w = 79`), `24.96%` (`HARE-256`, `N = 52,379, w = 131`), `74.48%` (`HARE-384`, `N = 104,869, w = 193`), and `74.16%` (`HARE-512`, `N = 173,981, w = 259`). Live 32-key link-wrapped runs across x86 Reference (`gcc -O2`, all 4 levels) and Optimized (`gcc -O3 -mavx2 -mpclmul`) confirm `[1..2]` `xof_get_bytes` calls across keys versus `[1..1]` or `[2..2]` (`spread = 0`) across 16 calls under a fixed secret key. (Under `-DHARE_SYMMETRIC_MODE_B`, each `xof_get_bytes` call additionally re-allocates and re-hashes the prefix in `symmetric_api_pkc.c:110–142`, amplifying refill latency, whereas the rejection branches and variable squeeze count in `vector.c` persist across all symmetric modes.) End-to-end `HARE-128` `kem_dec` under Valgrind Memcheck (tainting only `dk_pke`) reports `0` untainted control errors versus `1,733` (`Reference`, `gcc -O2`) and `17,818` (`Optimized`, `gcc -O3 -mavx2 -mpclmul`) errors hitting `vect_generate_random_support1`.

Distinct from `kem-16-6` (`set_bit_u8_buf` in Optimized GCC `-O3`) and sibling to `kem-33-1` and `kem-23-9`, this finding is rated Medium under `REPORT_CLASSIFICATION.md`'s Moderate remediation floor: replacing `vect_generate_random_support1` with `vect_generate_random_support2` would alter the key distribution and break KATs, so remediation requires either changing the serialized `sk` format to cache expanded `y` or implementing an unbiased fixed-work constant-time fixed-weight sampler across all three backends (`ref`, `avx256`, `sve`).

Fix: Store the expanded secret support or vector `y` in `sk` at key generation (updating `SECRET_KEY_BYTES`), or sample `y` with a fixed over-draw XOF budget and constant-time masked rejection/deduplication across `ref`, `x86_64/avx256`, and `aarch64/sve`.

### Reproducing

```sh
sh kem-16/reproduce_dec_support_regen_timing.sh
```

The standalone witness audits all 12 trees (`ref`, `x86_64/avx256`, and source-only `aarch64/sve`), computes the exact `20.07%`–`74.48%` analytical refill rates, checks `objdump -dr` on `vect_generate_random_support1`, verifies live 32-key `[1..2]` `xof_get_bytes` refill variance (versus `0` spread under fixed `sk`) across Reference `HARE-128..512` and Optimized AVX2 `HARE-128/384`, and runs end-to-end `HARE-128` `kem_dec` Valgrind Memcheck on Reference and Optimized builds against `0`-error untainted controls.

## kem-16-9: Clang lowers masked Reed-Solomon erasure and error locator helpers into secret-dependent branches on tested x86-64 builds; ARM SVE remains source-audited only

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Confirmed on the 8 x86 Reference/Optimized HARE trees under Clang `-O3` (6/8 at `-O2`; x86 Reference and Optimized `HARE-128` `-O2` stay branchless), via `_shared/hare_core/{ref,x86_64/avx256}/reed_solomon.c`. The 4 Additional ARM SVE trees share the same source-level `erasures[pos]` and `update_mask` operands but are **not compiled-confirmed**; generic AArch64 branch counts are not operand-specific evidence. Valgrind covers Reference trees always and Optimized AVX2 trees when supported
Discovery: Moderate
Exploitation: Secret-dependent conditional branches (and at `HARE-512` Reference Clang `-O3`, `cmove` pointer selection) on Reed–Solomon erasure indicators and Berlekamp–Massey discrepancy/degree update masks during `kem_dec`; no timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #614](https://github.com/ngcc-dev/ngcc-harness/issues/614)

All three HARE Reed–Solomon decoder backends (`_shared/hare_core/{ref,x86_64/avx256,aarch64/sve}/reed_solomon.c`) share identical C masking helpers (`ct_mask_u16`, `ct_select_u16`, `ct_nonzero_u16`, `ct_lt_u16`) used inside `compute_erasure_locator` and `compute_error_locator` during `kem_dec` (`crypto_kem_dec_status -> hqc_pke_decrypt -> code_decode -> reed_solomon_decode`). Their header comment (`reed_solomon.c:19–29`) documents best-effort source-level constant-time masking while noting that C compilers may still transform masks in target-dependent ways. In submitted CMake builds (`cmake/HareCompilerOptions.cmake`), Optimized x86 and Additional ARM SVE targets default to `-O3` while Reference targets default to `-O2`.

Under host x86-64 Clang 21.1.8, LLVM recognizes the two-valued `{0x0000, 0xFFFF}` masks returned by `ct_mask_u16` and lowers masked updates in `compute_erasure_locator` and `compute_error_locator` into conditional jumps (plus `cmove` pointer selection at `HARE-512` Reference `-O3`):

- **x86-64 Reference and Optimized builds (`8` trees, isolated `reed_solomon_decode` Valgrind Memcheck vs `0` untainted errors):** Clang `-O3` reports `46` (`HARE-128` Ref/Opt, `48` with higher error weight), `179` (`HARE-256` Ref/Opt), `177` (`HARE-384` Ref/Opt), `848`–`1,546` (`HARE-512` Ref), and `325` (`HARE-512` Opt) errors; Clang `-O2` reports `0` on `HARE-128` Ref/Opt and `172`–`522` across `HARE-256`, `-384`, and `-512` Ref/Opt. End-to-end `HARE-128` Reference `kem_dec` at Clang `-O3` (tainting only `dk_pke`) flags `reed_solomon.c` (`5,094` total errors vs `0` untainted).
- **Additional AArch64 SVE trees (`4`, source/operand audit only):** `aarch64/sve/reed_solomon.c` contains the same explicit `ct_nonzero_u16((uint16_t)erasures[pos])` and `update_mask = ct_mask_u16(update)` data flows, with at least five `ct_select_u16(update_mask, ...)` uses, across all four `HARE-{128,256,384,512}/kr-arm-sve` instances. The earlier generic `cbz`/`cbnz`/`tbz`/`tbnz` assembly count did not establish that those branches depend on these operands (and could include public loop/null checks), so no compiled ARM confirmation or `12/12` / `10/12` total is claimed.
- **GCC and barrier-patched controls:** In the standalone witness's four Reference GCC `-O3` Valgrind runs, HARE-128/-256/-512 report `0` errors; HARE-384 reports at most `3` algebraic-cancellation loop-bound shadow hits rather than a claimed universal GCC guarantee. Adding `__asm__ volatile("" : "+r"(m))` to `ct_mask_u16`, `ct_nonzero_u16`, and `ct_lt_u16` reduces `HARE-512` Reference Clang `-O2` and `-O3` Valgrind errors to `0`. No all-compiler/all-tree branchless claim is made.

Because remediation is a local 3-helper compiler barrier and no timing attack or key recovery is demonstrated, severity is Low.

Fix: Materialize the return values of `ct_mask_u16`, `ct_nonzero_u16`, and `ct_lt_u16` through an explicit compiler value barrier (`__asm__ volatile("" : "+r"(m));` under GCC/Clang) in `_shared/hare_core/{ref,x86_64/avx256,aarch64/sve}/reed_solomon.c`.

### Reproducing

```sh
sh kem-16/reproduce_clang_rs_locator_branch.sh
```

The standalone witness audits all 12 trees across the three RS backends, including explicit `erasures[pos]` and `update_mask` source operands. It runs isolated `reed_solomon_decode` Valgrind Memcheck across `HARE-{128,256,384,512}` Reference (and Optimized AVX2 only when supported) under host x86-64 Clang `-O2`/`-O3` against untainted, Reference GCC `-O3`, and 3-helper value-barrier controls, and verifies end-to-end `HARE-128` Reference `kem_dec` at Clang `-O3`. Its final output distinguishes the actual x86 scope from the source-only ARM scope; it performs no AArch64 compilation and makes no compiled ARM claim.
