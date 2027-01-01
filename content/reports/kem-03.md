<!-- synchronized report: kem-03/report.md -->
Candidate: BAG-Loong
Family: Code-based (rank metric)
Archive: [BAG-Loong.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/BAG-Loong.zip) (SHA-256: `2795fd57d3d00791652256362b4a21982116d3aad1fb63633dac923e0e76e05b`)

## kem-03-1: Secret-dependent pivoting in the Gabidulin decoder

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference implementations, all four parameter sets
Discovery: Moderate
Exploitation: Local control-flow/cache observer; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

Decapsulation forms a rank-code word by multiplying the public ciphertext component by secret `x` and adding the second ciphertext component (`src/loong_pke.c:1003-1014`). The Gabidulin decoder then searches for a pivot with a discrepancy-dependent `while` loop, swaps at the chosen index, and branches into different polynomial-update paths (`src/gabidulin.c:213-279`). The executed path and addresses thus depend on the recipient secret, not just public ciphertext. A co-resident timing/cache observer can learn information about the intermediate. No inversion from observed pivot sequences to the private vector, full key-recovery attack, or remote channel is shown; a key-dependent pivot is not by itself a Critical break.

Constant-time fix (moderate, hence Medium): the pivot search loop, data-dependent swaps and update branches must be replaced by a fixed-iteration decoder with masked pivot selection and swaps. That technique is published (Bettaieb, Bidoux, Gaborit and Marcatel, PQCrypto 2019) and has moderate cost, so this is a substantial rewrite without a significant performance loss.

### Reproducing

The source-level witness is the decapsulation call in `src/loong_kem.c:217-218`, the secret-key product in `src/loong_pke.c:1003-1014`, and the value-dependent pivot loop in `src/gabidulin.c:213-279` under `Implementations/Reference_Implementation/Loong-Block-ms-128/`. The same files occur in the other reference parameter directories. See `constant_time.md` for the secret/public classification.

## kem-03-2: The rejection key does not bind the received ciphertext

Severity: Medium
Status: Confirmed
Layer: Design
Affected: All BAG-Loong parameter sets
Discovery: Moderate
Exploitation: Observable rejection keys give a plaintext-checking and decoding-failure oracle; challenge-key recovery is unshown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

Algorithm 2 (§1.4) specifies `K(ξ, ct')` on rejection, where `ct'` is the re-encryption of the decrypted message rather than the received ciphertext. The code follows it (`loong_kem.c:229–246`). Distinct invalid ciphertexts with the same decryption therefore share a rejection key, exposing a plaintext-checking and decoding-failure oracle when keys are observable. This departs from standard Fujisaki–Okamoto rejection, so the stated IND-CCA2 proof does not establish the submitted construction's claim. A mauled challenge returns `K(ξ, c*)`, not the challenge key `K*`; the witness demonstrates rejection-key collisions, not challenge-key recovery or a full IND-CCA2 attack.

Reclassified on 2026-10-17 from High to Medium. The current classification policy (`security/REPORT_CLASSIFICATION.md`, Medium) lists "a stable decryption-failure or reaction oracle without a completed recovery" as a Medium example. This finding demonstrates such an oracle. No BAG-Loong recovery of either the secret key or a challenge key that uses this oracle is documented. If such a recovery is shown, the rating should be raised again. The mechanism, the witness and the reproducer are unchanged.

### Reproducing

```sh
python3 kem-03/reproduce_rejection_key.py kem-03/lib/libBAG-Loong-128.so
```

## kem-03-3: Public support spaces reduce secret-key recovery to linear algebra

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all four parameter sets
Discovery: Moderate
Exploitation: 0.049–0.988 seconds for public-key recovery in the published Python experiments
Credit: Zihan Liu
Date: 2026-09-27
Reference: [Liu, “Linear Key Recovery in the BAG-Loong Reference Implementation,” ePrint 2026/2223](https://eprint.iacr.org/2026/2223)

The specification calls for secret random support spaces for the PKE matrices `X` and `Y`. While choosing those supports, the reference sampler ignores its XOF reader and builds one public pool `1,beta,beta^2,...`; fixed overlapping slices are the two supports. The matrix coefficients are still sampled from the seed-dependent XOF. Expanding the public relation `S=H*X+Y` over `F_2` and projecting away the known support of `Y` leaves a binary linear system for `X`. Encryption uses the same fixed-pool sampler, so the supports of `R1`, `E`, and `R2` are public too.

The paper gives two independent solvers. On all 40 supplied KAT records, their reduced matrices had full column rank and recovered `X` exactly. A KEM secret key assembled from the public seed, recovered `X`, public key, and an arbitrary rejection secret decapsulated every valid KAT ciphertext to the reference session key; replacing `X` by zero rejected. Mean Python recovery times were 0.049, 0.171, 0.432, and 0.988 seconds for the 128-, 256-, 384-, and 512-bit sets. This is complete public-key recovery of the decryption capability, independent of decoder timing.

An independent source-linked witness recovered `X` byte for byte from five fresh BAG-Loong-128 public keys. Every column's binary system had rank 210/210; the five recoveries took 0.66–0.68 seconds each on this host. The secret key was used only afterward to check the recovered bytes.

### Reproducing

```sh
python3 kem-03/reproduce_public_supports.py
make -C kem-03 reproduce-public-supports
```

The first command checks all four archived samplers, the `S=H*X+Y` source operation, and the reported reduced-system dimensions. The second builds the submitted 128-bit source and recovers `X` from five fresh public keys, requiring full rank and a byte-for-byte match with the secret used to generate each key. The ePrint reports the full 40-key elimination and unmodified-decapsulation experiment; its solver code was not released with the paper.

## kem-03-4: Merged support reduces rank-decoding costs below three claimed levels

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BAG-Loong-256, -384, and -512 parameters
Discovery: Non-trivial
Exploitation: Estimated classical key-recovery costs of 2^243.3, 2^333.3, and 2^432.9; no full-parameter attack executed
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/632RW5CKKAJXJ3GBZ7ZL6RE7CLCVYFGQ/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/e6b324cd411758ab5b18a08de999276bf260c9aa/bag-loong-spec-level)

The key-recovery instance in Equation (1) (physical p. 11) has error rank `t1+t2-g`, because the two secret supports share a `g`-dimensional intersection. The §3.3.2 PRR analysis (physical p. 18) and Table 5's PRR column (physical p. 22) instead price two separate ranks `t1+t2`; the OJ and MM columns (Theorems 3.2 and 3.4, physical pp. 16 and 22) already use `t1+t2-g`. Measured keys have merged ranks 6, 8, 9, and 10. In bit operations, the wrapper's closed-form `omega=2.807` calculation gives `2^246.9`, `2^330.7`, and `2^430.3` for the affected sets; CryptographicEstimators 2.1.1 gives conservative `omega=3` key-recovery costs of `2^243.3`, `2^333.3`, and `2^432.9`. Both sets of estimates are below their claims. The reported `2^403.5` cost for the 512-bit ciphertext instance assumes its message is already known, so it is not used here as a KEM attack bound. The 128-bit set clears its target for `omega=2.81` and 3.

The pinned package measures the merged ranks on 80 keys generated with the specified random-support distribution and performs complete reduced-scale recovery of `X`, with controls for the separate-block model. It does not execute the full-parameter attacks.

### Reproducing

```sh
./kem-03/reproduce_spec_level.sh
```

The wrapper pins the public package, runs real-key measurements, reduced-scale recoveries, and a closed-form certificate. It always checks the closed-form `omega=2.807` values `2^246.9/2^330.7/2^430.3`; it checks the estimator values only when the optional CryptographicEstimators dependency is installed, otherwise printing `NOT CHECKED`. The full package can take about 20 minutes.

## kem-03-5: The decoder rejects supports permitted by the specification

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All four BAG-Loong reference parameter sets when sampling follows Algorithm 1
Discovery: Non-trivial
Exploitation: The submitted decoder rejected 40/40 honest KEM round trips with a specification-conforming sampler
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/632RW5CKKAJXJ3GBZ7ZL6RE7CLCVYFGQ/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/e6b324cd411758ab5b18a08de999276bf260c9aa/bag-loong-spec-level)

Algorithm 1 (physical p. 6) requires random support spaces with the listed intersection. Under that distribution, the residual tail has support dimension 38, 57, 72, and 82, above the listed `epsilon=33,51,66,73` (Table 1, physical p. 8). In the specification `epsilon` is a minimum used in the failure analysis, not a maximum decoder input. The reference decoder nevertheless rejects when `tail_rank > epsilon` (`augabidulin.c:30,140,145`).

A source-level repair that makes the sampler follow all three specified support conditions exceeded `epsilon` in 400/400 ciphertexts and produced 0/40 correct KEM round trips. In a separate local patch check not exercised by the wrapper, lifting the decoder's cap restored 40/40; the archived nonconforming sampler also passed 40/40. This is a limited implementation/conformance defect, not a failure of the specified augmented code. The tail-dimension formula follows Liu, ePrint 2026/2223, Equation (10).

### Reproducing

```sh
./kem-03/reproduce_spec_level.sh
```

## kem-03-6: The specification's maximal-minors formula gives costs below all four targets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: BAG-Loong-128, -256, -384 and -512 parameters
Discovery: Non-trivial
Exploitation: Estimated classical costs of 2^120.7, 2^221.8, 2^310.7 and 2^393.9 from the specification's own formula, and 2^113.1, 2^212.3, 2^299.1 and 2^386.7 with the reported refinements; no attack executed
Credit: Tianrui Wang, Anyu Wang, Yuxuan Li, Qicheng Teng and Bo Pang; evaluation of Theorem 3.4 and cost replay by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [Wang et al., *Decoding Cost Lens: Cost Estimation for Code-Based Cryptography*, ePrint 2026/2994](https://eprint.iacr.org/2026/2994), §4 and Tables 6–7
Follow-up source: [the BRQC, BRA and C-Multi-UR-AG teams' 2026-11-25 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/)

Theorem 3.4 (physical p. 22) prices the maximal-minors (MM) attack on a two-block instance with ranks `t1`, `t2` and support intersection `g`. After `a` coordinates are guessed to be zero, the cost is `2^(a·t) · m·N2 · T2^(ω−1)`, minimized over the guesses that leave `m·N2 ≥ T2 − 1`. Table 5 on the same page declares the MM costs below for key and message recovery. Evaluating the theorem for the submitted parameters gives much less. With ω = 2.807, as exponents of 2:

| Set | Key | Message | Declared key, message | Target |
|---|---:|---:|---:|---:|
| BAG-Loong-128 | 122.4 | 120.7 | 158, 139 | 128 |
| BAG-Loong-256 | 221.8 | 235.0 | 286, 292 | 256 |
| BAG-Loong-384 | 310.7 | 349.4 | 403, 469 | 384 |
| BAG-Loong-512 | 451.2 | 393.9 | 626, 534 | 512 |

Each set's cheaper route is below its target, by 7 to 118 bits. With ω = 3 the four minima are 2^127.0, 2^229.2, 2^319.2 and 2^404.1: still below target, but by only one bit at BAG-Loong-128.

Wang et al. report lower costs from two refinements. Key generation fixes `1 ∈ Supp(Y)` (Algorithm 1, physical p. 6), which gives the key instance one more known coordinate, and they count the equations of the two overlapping blocks after each guess. Ordinary MM then costs 2^117.9, 2^217.1 and 2^304.9 for key recovery at the first three sets, and 2^393.5 for message recovery at BAG-Loong-512, all at ω = 2.8. Their zero-direction variant (ZD-MM) leaves the last zero unguessed and tests every direction in one block against a kernel that is computed once. It gives 2^113.1, 2^212.3 and 2^299.1 for those key recoveries and 2^386.7 for that message recovery.

These are cost estimates in the specification's own model: operation counts without constants, and MM equations assumed independent. No decoding was run.

In a [2026-11-25 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/75FDLOEPQAYGUJS4KFKKZPTMLJPOSKST/), the BRQC, BRA and C-Multi-UR-AG teams dispute the paper's ZD-MM model. They say its equation counts do not show that the matrices have the ranks it needs, and that it has not been run on an instance. They also say that the paper's coefficient matrix for BAG-Loong's merged errors is not fully reduced. The costs claimed here come from Theorem 3.4 itself, with the specification's own equation count, and do not use ZD-MM. The ZD-MM figures above are the paper's and have not been validated.

### Reproducing

```sh
python3 security/rank_mm_costs.py --report-id kem-03-6
```

The witness evaluates Theorem 3.4 for all four sets and recomputes the paper's sixteen ordinary-MM and ZD-MM exponents to three decimals, the ordinary-MM ones by its own search over guesses and punctures.

## kem-03-7: The API wrapper returns a decapsulation-failure code on implicit rejection

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Loong-128, -256, -384 and -512; `loong_kem_decapsulate` and the `kem_dec` wrapper of all four reference trees
Discovery: Trivial
Exploitation: Ciphertext-validity oracle through the public return value; no standalone IND-CCA break demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #214](https://github.com/ngcc-dev/ngcc-harness/issues/214)

BAG-Loong's decapsulation "uses implicit rejection with a fallback value ξ ∈ {0,1}^512" (physical p. 5), and Algorithm 2's Decap outputs `K(k′, ct′)` when `ct′ = ct` and otherwise `K(ξ, ct′)`, with no failure output (physical p. 7). `loong_kem_decapsulate` selects the secret with `loong_ct_select` and derives the key from it (`loong_kem.c:237–243`), then sets `status = LOONG_ERR_CRYPTO_REJECT`, which is −1 (`loong_status.h:5`), when the check failed (`:244–246`); the cleanup keeps the rejection key in that case (`:248–249`). `kem_dec` returns the status unchanged (`KEM_AlgorithmInstance.c:102`). The four trees have identical `loong_kem.c` and wrappers.

A modified ciphertext of the correct size therefore reports its invalidity through the return value. At all four sets, a one-bit change at the first, middle or last byte of an honest ciphertext made `kem_dec` return −1 after writing a deterministic key that differs from the encapsulated one; two honest ciphertexts returned 0 with their encapsulated keys.

Explicit-rejection transforms can be secure, so the status alone is not an IND-CCA break; the finding is that the submitted API exposes the branch that the specified transform keeps implicit.

Fix: Return 0 after every decapsulation of a correctly sized ciphertext and reserve negative codes for API errors.

### Reproducing

```sh
sh kem-03/reproduce_rejection_status.sh
```

The script checks the cited lines in all four trees, builds the four sets with the submitted flags (`-std=c99 -O2`) and decapsulates an honest ciphertext, a second honest ciphertext and the first with one bit flipped at three positions. It takes about 8 seconds.

## kem-03-8: Clang compiles masked FO selector loong_ct_select into secret-dependent pointer selection and single-source loads

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BAG-Loong-128, -256, -384 and -512; all four Reference_Implementation trees (byte-identical src/ct_util.c and src/loong_kem.c; Optimized_Implementation and Additional_Implementation are empty) when compiled with Clang (-O2, -O3, -Os); GCC 15.2 (-O2, -O3) preserves unconditional dual loads
Discovery: Moderate
Exploitation: Secret-dependent memory-access addresses (64 B from stack g and 0 B from sk_view.xi on valid ciphertexts vs 0 B from g and 64 B from sk_view.xi on rejected ciphertexts) leaking the FO ciphertext-validity bit across distinct cache lines and pages; unmodified loong_kem.c:244–246 already leaks validity via its -1 return code (kem-03-7), and this address leak persists once kem-03-7 is fixed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #559](https://github.com/ngcc-dev/ngcc-harness/issues/559)

Across all four submitted reference trees (`Reference_Implementation/Loong-Block-ms-{128,256,384,512}`; `Optimized_Implementation` and `Additional_Implementation` are empty), `src/ct_util.c` and `src/loong_kem.c` are byte-identical. During decapsulation (`loong_kem_decapsulate`, `src/loong_kem.c:237–243`), after comparing `ct_prime` against `ct_view.core` via `loong_ct_equal` (`src/ct_util.c:3–18`, a full-length OR-accumulator loop), lines 239–240 invoke `loong_ct_select(selected_secret, g, sk_view.xi, LOONG_KEM_G_SECRET_BYTES, (unsigned char)valid)` (`64` bytes) to select between the stack-allocated re-encryption secret `g` and the long-term implicit-rejection secret `sk_view.xi` inside the caller's `sk` buffer before `loong_hash_kdf` (`:241–243`). `loong_ct_select` (`src/ct_util.c:20–34`) constructs `m = (unsigned char)(0U - (unsigned int)(mask != 0))` (`:25`) and blends `out[i] = (if_one[i] & m) | (if_zero[i] & ~m)` (`:31–33`).

When compiled with Clang 21.1.8 at the shipped `-O2` level, `-O3`, or `-Os`, LLVM recognizes that `m` is loop-invariant (`0x00` or `0xFF`) over non-`volatile` loads and rewrites the masked byte loop into `test` + `cmove`/`cmovne` pointer selection (`8` pointer-select `cmov` → `movups` single-source load pairs in standalone `loong_ct_select` at `-O2`/`-O3`, and `cmove %rdx,%rsi; mov (%rsi,%rcx,1),%al` at `-Os`), dereferencing **only** the selected buffer. Under Valgrind 3.26.0 Lackey byte-load tracing, `loong_ct_select` reads `64` B from `g` and `0` B from `sk_view.xi` when `valid = 1` versus `0` B from `g` and `64` B from `sk_view.xi` when `valid = 0`; under Valgrind Memcheck (`--track-origins=yes`) tainting only the `mask` argument via `-Wl,--wrap=loong_ct_select` during `kem_dec`, Clang `-O2` and `-O3` report `4 errors from 2 contexts` (`Use of uninitialised value`) against `0` on untainted controls. GCC 15.2 `-O2` and `-O3`, as well as Clang `-O2` with a 1-line value barrier (`__asm__ __volatile__("" : "+r"(m));`), load both `g` and `sk_view.xi` unconditionally (`64` B / `64` B) with `0` pointer-selected loads and `0` Valgrind errors.

In unmodified code, `loong_kem.c:244–246` immediately leaks `!valid` publicly by returning `LOONG_ERR_CRYPTO_REJECT` (`-1`, `kem-03-7`), whereas `kem-03-8` remains as a cache-line / page-address leak of `valid` once `kem-03-7` is repaired.

Fix: Place an optimization barrier on the mask byte `m` in `loong_ct_select` (for example `__asm__ __volatile__("" : "+r"(m));` under GCC/Clang, or `volatile` dual-source word loads) so both buffers are always read before masking, alongside removing the explicit `-1` rejection status of `kem-03-7`.

### Reproducing

```sh
sh kem-03/reproduce_clang_ct_select_cmov.sh
```

The standalone witness verifies byte-identity of `src/ct_util.c` and `src/loong_kem.c` across all four reference trees, checks `objdump -d` disassembly across all four sets under GCC `-O2`/`-O3` and Clang `-O2`/`-O3`/`-Os` plus a barrier-patched Clang `-O2` control, and runs Valgrind Memcheck (`--track-origins=yes`) and Lackey byte-load verification on `Loong-Block-ms-128` in a temporary directory. It runs in about 4 seconds.

## kem-03-9: loong_pke_encrypt_derandomized overwrites LOONG_ERR_ALLOC before checking twelve calloc pointers, making kem_enc fail open on OOM

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: BAG-Loong-128, -256, -384 and -512; all four Reference_Implementation trees (byte-identical src/loong_pke.c and src/loong_kem.c)
Discovery: Moderate
Exploitation: On any of twelve candidate-owned fixed-size calloc failures inside loong_pke_encrypt_derandomized, kem_enc returns 0 with an all-zero PKE ciphertext core (ct = 0^{LOONG_PKE_CT_BYTES} || salt) and a shared secret blinded by fresh random m, while unfaulted kem_dec rejects ct (-1, ss_dec != ss_enc on 12/12 sites); no secret key or session key is recoverable from public data
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #568](https://github.com/ngcc-dev/ngcc-harness/issues/568)

In `loong_pke_encrypt_derandomized` (`src/loong_pke.c:834–866`, byte-identical across all four `Reference_Implementation/Loong-Block-ms-{128,256,384,512}` trees), `int status = LOONG_ERR_ALLOC;` (`:834`) is immediately overwritten by `status = loong_public_key_parse(&pk_view, pk, pk_len_bytes);` (`:845`, returning `LOONG_SUCCESS = 0` on any valid public key) before allocating and checking the 12 candidate-owned `rbc_elt` buffers (`g`, `h`, `s`, `m`, `support_re`, `support_r2`, `r2`, `r1`, `e`, `c1`, `c2`, `mg` at `:850–865`). (Neither `loong_pke_keygen` at `:739` nor `loong_pke_decrypt` at `:989` overwrites `status` prior to its allocation check.)

Whenever any of those 12 `calloc` calls fails (`i = 0..11`, call indices `3..14` in `kem_enc`), `goto cleanup;` (`:865`) returns `status = 0` (`LOONG_SUCCESS`) without writing `ct_core`, which `loong_kem_encapsulate` zero-allocated at `src/loong_kem.c:130`. Consequently, `loong_kem_encapsulate` → `kem_enc` (`src/loong_kem.c:148–160`, `src/KEM_AlgorithmInstance.c:81`) returns `0` with an all-zero core ciphertext `ct = 0^{LOONG_PKE_CT_BYTES} || salt` (`3,055` / `8,384` / `15,096` / `21,644` zero bytes) and `ss = KDF(g, 0^{LOONG_PKE_CT_BYTES})`, where `g = G(ID(pk), m, salt)` still hashes fresh random `m` (`:135–143`). Unfaulted `kem_dec` fails FO re-encryption and rejects `ct` (`rc = -1` per `kem-03-7`, outputting the fallback rejection key `ss_dec != ss_enc` on `12/12` sites). In `kem_dec` on an honest nonzero ciphertext, a failed `calloc` during FO re-encryption likewise leaves `ct_prime = 0 != ct_core` and returns `-1`. Because `ss` remains blinded by fresh secret `m` and no long-term key is exposed (contrasting with `kem-04-7`), severity is Low under the allocation-failure policy.

Fix: Set `status = LOONG_ERR_ALLOC;` explicitly inside the 12-pointer allocation-failure branch at `src/loong_pke.c:862–866` before `goto cleanup;`.

### Reproducing

```sh
sh kem-03/reproduce_enc_calloc_fail_open.sh
```

The standalone witness checks byte-identity of `src/loong_pke.c` and `src/loong_kem.c` across all four trees, builds unmodified `Loong-Block-ms-128` plus a 1-line patched copy in a temporary directory with `-Wl,--wrap=calloc`, and verifies all 12 `calloc` sites against unfaulted and patched controls (< 2 seconds).

## kem-03-10: Lemmas 3.1 and 3.2 state passive IND-CPA bounds without decapsulation queries or DFR, Section 3.2 inverts the classical-to-quantum implication, and Lemma 3.2 is vacuous at BAG-Loong-128's 80-bit quantum target

Severity: High
Status: Proof gap
Layer: Design
Affected: BAG-Loong specification (kem-03-spec.pdf §2.2 printed p. 9 / PDF p. 10 and §§3.1–3.2 printed pp. 13–14 / PDF pp. 14–15); all four parameter sets (IND-CCA2 omission and inverted QROM implication), with numerical Lemma 3.2 vacuity on BAG-Loong-128 at Q = 2^80
Discovery: Moderate
Exploitation: Proof gap only; no new cryptanalytic attack demonstrated beyond kem-03-2, kem-03-3, kem-03-4, and kem-03-6
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-31
Original source: [GitHub issue #576](https://github.com/ngcc-dev/ngcc-harness/issues/576)

Sections 3.1 and 3.2 of `kem-03-spec.pdf` (printed pp. 13–14 / PDF pp. 14–15) claim `IND-CCA2` security for `BAG-Loong.KEM` in the ROM and QROM via the salted Fujisaki–Okamoto transform `SFO[PKE, G, H, len_salt]` (`[11]`), but contain four specification proof defects:

1. **Passive `IND-CPA` bounds in place of `IND-CCA2` (Lemmas 3.1 and 3.2, PDF p. 15):** Both Lemma 3.1 (ROM) and Lemma 3.2 (QROM) copy passive `IND_{n_c,n_u}-CPA` KEM bounds (`Adv_{KEM}^{IND-CPA}(B) <= n_u n_c(n_c-1)/(|M| 2^{len_salt}) + 2 t (q_H + q_G)/|M| + 2 Adv_{PKE}^{IND-CPA}(A)` in ROM; `4 sqrt(d Adv_{PKE}^{IND-CPA}) + n_u n_c(n_c-1)/(|M| 2^{len_salt}) + 4 sqrt(d t (q_H + q_G)/|M|)` in QROM), completely omitting decapsulation-oracle queries `q_D`, decapsulation simulation, and the decryption-failure rate `delta(n_u)` (mentioned only in the correctness hypothesis), while mismatching Algorithm 2's non-standard rejection key `K(ξ, ct')` (`kem-03-2`), yet immediately concluding *"Apparently, by the above lemma, BAG-Loong.KEM ... is an IND-CCA2 secure key encapsulation mechanism."* Lemma 3.2 also copy-pastes *"in the random oracle model"* and leaves `eCO.Ext` undefined.
2. **Inverted classical-to-quantum implication (§3.2, PDF p. 15):** Section 3.2 opens with *"Since classical computers are special cases of quantum computers, the classical security reduction for IND-CPA security of BAG-Loong still holds in the quantum model, and thus no additional reduction proof is provided in this section."* Because classical adversaries are a subset of quantum adversaries, quantum security implies classical security, not the converse; a classical reduction does not establish post-quantum PKE security or handle quantum adversaries.
3. **Vacuous Lemma 3.2 QROM bound on `BAG-Loong-128` at `Q = 2^80`:** Section 2.2 (PDF p. 9) claims `(128, 256, 384, 512)`-bit classical and `(80, 128, 192, 256)`-bit quantum security (`LOONG_QUANTUM_SECURITY_BITS = 80` at 128), with plaintext bit lengths `k·m = 141, 268, 415, 582` (`src/loong_parameters.h` and Table 1, PDF p. 8). At NGCC's 80-bit quantum query budget (`t = 1, q_G = 0, d = q_H = Q = 2^80`), Lemma 3.2's additive term `4 sqrt(d t (q_H + q_G) / |M|)` on `BAG-Loong-128` (`|M| = 2^141`) evaluates to **`2^{+11.5} ≈ 2,896.3 > 1`**, becoming vacuous (`>= 1`) above `Q = 2^{68.5}` (`2^{68.0}` for `q_H = q_G = Q`). On `BAG-Loong-256/384/512`, that term at `d = q_H = 2^{128, 192, 256}` is non-vacuous (`2^-4.0`, `2^-13.5`, `2^-33.0`, or `2^-68.0` / `2^-109.5` / `2^-161.0` at depth `d = 1`), though `IND-CCA2` decapsulation simulation is omitted at all four tiers.
4. **Zero denominator in §2.2 DFR formula (printed p. 9 / PDF p. 10):** The augmented Gabidulin DFR product prints denominator `(q^j - q^j)` (`= 0` for every term with `i >= 1`, a misprint for `q^i - q^j`).

Rated `High / Proof gap / Design` under `security/REPORT_CLASSIFICATION.md:109–114,178–194`: the candidate-specific Lemma 3.2 bound becomes vacuous at `Q = 2^80`, below the evaluation ceiling, even though no concrete attack follows. The `IND-CCA2` and QROM reduction proofs are independently incomplete across every parameter set.

Fix: Replace Lemmas 3.1 and 3.2 with explicit `IND-CCA2` FO/SFO reductions in the ROM and QROM that bind the received ciphertext (`kem-03-2`) and include `q_D` and `delta(n_u)`, provide a post-quantum reduction in §3.2 instead of the inverted implication, enlarge `|M|` (or tighten the QROM reduction) so `BAG-Loong-128` remains `< 1` at `Q = 2^80`, and correct `(q^j - q^j)` in §2.2.

### Reproducing

```sh
python3 kem-03/reproduce_lemma31_32_cca_qrom_gap.py
```

The standalone script checks all four `loong_parameters.h` headers (and verifies the PDF/Markdown anchors when present), evaluates Lemma 3.2's QROM bound and vacuity thresholds across all four sets, and checks the classical-vs-quantum implication counterexample (< 1 second).

## kem-03-11: Field multiplication and modular reduction branch on secret bits and limbs during decapsulation

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BAG-Loong-128, -256, -384 and -512; all four Reference_Implementation trees (byte-identical `lib/rbc-{47,67,83,97}/rbc_elt.c`; `Optimized_Implementation` and `Additional_Implementation` are empty)
Discovery: Trivial
Exploitation: Local branch trace on secret binary-field operands during key generation, encapsulation, and decapsulation (594,091 Valgrind Memcheck errors across 45 contexts in `Loong-Block-ms-128` GCC `-O2` `kem_dec`); no physical timing channel or side-channel key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #598](https://github.com/ngcc-dev/ngcc-harness/issues/598)

Across all four submitted reference trees (`Reference_Implementation/Loong-Block-ms-{128,256,384,512}`; `Optimized_Implementation` and `Additional_Implementation` are empty, no PCLMUL path is supplied, and all four candidate `Makefile`s specify `CFLAGS ?= -std=c99 -O2`), `lib/rbc-{47,67,83,97}/rbc_elt.c` is byte-identical. `rbc_elt_mul(o, a, b)` (`rbc_elt.c:173–209`) branches on every coefficient bit of `a` (`if (rbc_elt_get_coefficient(a, i) != 0)` at `:186`), calls `xor_shifted(product, b, i)` (`:21–42`), which skips zero limbs of `b` via `if (limb == 0 || out_word >= RBC_PRODUCT_WORDS) continue;` (`:32`), and reduces `product` bit-by-bit via `if (raw_get_bit(product, (unsigned int)d) != 0)` (`:192–201`); `rbc_elt_inv` (`:241–263`) also checks `if (rbc_elt_is_zero(a))` (`:249`).

During decapsulation (`src/loong_kem.c:217–218` → `pke_decrypt_internal` in `src/loong_pke.c:1003–1014`), `matrix_mul(c1x, c1, LOONG_N2, LOONG_N, x, LOONG_N1)` passes public ciphertext `c1` as `a` and long-term secret `x` as `b`, leaking `x` through `xor_shifted`'s `limb == 0` check and the modular reduction's `raw_get_bit(product, d)` branches on `c1 * x`. Downstream in `augabidulin_code_decode`, `qpoly_set_interpolate_zero`, `qpoly_evaluate`, and `gabidulin_code_decode_with_annihilator` (as well as `kem_keygen` and FO re-encryption `matrix_mul`), secret values also occupy `a`, reaching `:186`.

Disassembly (`objdump -d`) at shipped `-std=c99 -O2` across all four trees confirms conditional jumps in `rbc_elt_mul`/`xor_shifted` (`12` under GCC 15.2, `11` under Clang 21.1.8) and `rbc_elt_inv` (`5` under GCC, `4` under Clang). Under Valgrind 3.26.0 Memcheck, isolated `rbc_elt_mul` on `Loong-Block-ms-128` reports `114` errors (`3` GCC / `4` Clang contexts when both operands are tainted; `67` errors / `2` contexts when only `b` is tainted) versus `0` on untainted and branchless-masked controls, and end-to-end `kem_dec` (`sk + LOONG_SK_X_OFFSET` tainted) reports `594,091` errors across `45` contexts under GCC `-O2` versus `0` untainted (under Clang `-O2`, `rbc_elt_set_coefficient` at `:149` branches during `logical_vec_decode` and launders Memcheck taint before `matrix_mul`, while `qpoly_evaluate` launders taint before the `31` `rbc_elt_inv` calls in `kem_dec`). `kem-03-spec.pdf` makes no constant-time claim, no physical timing channel is measured, and the repair is local, hence Low.

Fix: Replace the bit, zero-limb, and reduction branches in `rbc_elt_mul` and `xor_shifted` with carry-less multiplication or full-width masked word operations (`uint64_t mask = 0ULL - bit;` guarded by a compiler value barrier) and branchless word-level polynomial reduction, and remove the zero-check branch from `rbc_elt_inv`.

### Reproducing

```sh
sh kem-03/reproduce_rbc_elt_mul_reduce_branch.sh
```

The standalone witness verifies byte-identity of `rbc_elt.c` across all four reference trees (and empty `Optimized_Implementation`/`Additional_Implementation`), checks GCC and Clang `-O2` disassembly across all four parameter sets, and runs Valgrind Memcheck on isolated `rbc_elt_mul` (GCC, Clang, untainted, and branchless-masked controls) and end-to-end `Loong-Block-ms-128` `kem_dec` (~4 seconds).

## kem-03-12: Support and linear-combination samplers execute secret-indexed accesses, hardware division, retry loops, and bit branches

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: BAG-Loong-128, -256, -384 and -512; all four Reference_Implementation trees (byte-identical `src/loong_pke.c`)
Discovery: Trivial
Exploitation: Source-confirmed secret-indexed accesses plus local divider-latency and branch traces during one-shot `kem_keygen`, `kem_enc`, and per-ciphertext `kem_dec` FO re-encryption (4,190–4,685 Valgrind Memcheck errors on `Loong-Block-ms-128`); static `sk` stores pre-expanded `x` and is not re-sampled during `kem_dec`, and no physical timing channel or recovery is demonstrated. The dynamic logs are not line-specific for `occupied[pos]` / `out[pos]`, so those indexed accesses remain source-confirmed rather than independently runtime-attributed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #599](https://github.com/ngcc-dev/ngcc-harness/issues/599)

Across all four submitted reference trees (`Reference_Implementation/Loong-Block-ms-{128,256,384,512}`), `src/loong_pke.c` is byte-identical. During key generation (`loong_pke_keygen_derandomized`, `:758–767`), encapsulation, and `kem_dec` Fujisaki–Okamoto re-encryption (`loong_pke_encrypt_derandomized`, `:882–896`), `sample_from_support` (`:466–528`) and its helpers `read_position` (`:420–437`) and `random_combination` (`:439–464`) operate on secret XOF output:

- **Hardware unsigned division (`loong_pke.c:435`):** `read_position` reduces a 16-bit secret word via `*position = x % size;` where `size` varies across runtime callers (`LOONG_PKE_XS_SIZE`, `LOONG_PKE_C1_SIZE`, `LOONG_PKE_C2_SIZE`), compiling to variable-latency hardware `div` instructions at shipped `-std=c99 -O2` across all four trees (`1` `div` per tree under GCC 15.2; `5, 1, 1, 1` `div` instructions under Clang 21.1.8).
- **Secret-indexed loads/stores and collision-retry loop (`:491–517`):** `sample_from_support` loops `while (!placed && attempts < LOONG_PKE_POSITION_ATTEMPTS)` (`:491`), indexes `occupied[pos]` (`42–131` B) and `out[pos]` (`336–2,096` B) at `:502–504`, and branches on `if (occupied[i] != 0 || ...)` (`:516`).
- **Per-bit mask branches (`:459`):** `random_combination` branches on every secret combination bit via `if (((mask[i / 8U] >> (i % 8U)) & 1U) != 0)`. (Although the support subspaces themselves are fixed public pools due to `kem-03-3`, the placement positions `pos` and linear-combination masks remain secret.)

Valgrind 3.26.0 Memcheck on `Loong-Block-ms-128` confirms both `Use of uninitialised value` and `Conditional jump` errors somewhere in `loong_pke.c` (`4,190` errors / `11` contexts in `kem_keygen` with `keygen_seed` tainted; `4,685` / `15` under GCC `-O2` and `4,670` / `69` under Clang `-O2` in `kem_dec` FO re-encryption with `theta` tainted; `0` on untainted controls). The witness does not filter those dynamic records to lines `:502–504`; accordingly, `occupied[pos]` and `out[pos]` are explicit source-audit findings, not separately line-attributed Valgrind results.

Unlike BRQC (`kem-07-9`), BRA (`kem-06-10`), and C-Multi-UR-AG (`kem-10-8`) — which store only a secret seed and re-sample static `(x, y)` on every `kem_dec` — BAG-Loong stores pre-expanded `x_bytes` directly in `sk` (`src/loong_pke.c:790`, decoded via `logical_vec_decode` in `pke_decrypt_internal`), so `kem_dec` runs `sample_from_support` only on per-ciphertext FO re-encryption randomness `theta = G(ID(pk), m', salt)`. Combined with the absence of a constant-time claim in `kem-03-spec.pdf` and no measured timing channel, this matches `kem-19-6` and is rated Low.

Fix: Replace `x % size` with rejection sampling over a power-of-two mask or constant-time Barrett multiplication, place pivot coordinates via a fixed-pass oblivious scan or constant-time sorting network instead of secret-indexed `occupied[pos]` / `out[pos]` accesses, and mask linear combinations in `random_combination` with `uint64_t m = 0ULL - bit;`.

### Reproducing

```sh
sh kem-03/reproduce_support_comb_sampler_sidechannel.sh
```

The standalone witness checks byte-identity of `src/loong_pke.c` and pre-expanded `sk` storage across all four reference trees, verifies hardware `div` instructions in `loong_pke.o` across all four sets under GCC and Clang `-O2`, and runs Valgrind Memcheck on `Loong-Block-ms-128` `kem_keygen` and `kem_dec` FO re-encryption against untainted controls. Its dynamic checks establish `loong_pke.c` taint/branch reports but are not line-specific for `occupied[pos]` / `out[pos]`; those two indexed accesses are checked only in the source audit (~4 seconds).
