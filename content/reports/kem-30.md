<!-- synchronized report: kem-30/report.md -->
Candidate: PolarLAC
Family: Lattice-based (module-LWE with polar-code decoding)
Archive: [PolarLAC.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/PolarLAC.zip) (SHA-256: `906be26ce8d27de335b691ff8490b2344b46d7519d88c799cba0242324e4882c`)

## kem-30-1: Re-encryption rejection sampling leaks the decrypted-message class

Severity: Critical
Status: Probable
Layer: Side-channel
Affected: The rejection sampler occurs in all 20 reference and optimized x86/ARM trees; practical recovery demonstrated on PolarLAC-Light reference
Discovery: Hard
Exploitation: Complete recovery of all 512 secret coefficients from physical decapsulation timings, followed by decryption of a fresh ciphertext
Credit: Zhenyu Xiong and Mingsheng Wang; practical recovery by Jian Weng, Chi Cheng, Haochen Dou, Qian Guo, Thomas Johansson, Yanbin Pan, Dachao Wang, and Tianrun Yu
Date: 2026-09-27
Follow-up source: [PolarLAC team's PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/NUOASTPTGEHI4GSVCJKRJFHSIXOECO5T/)

Practical follow-up: [Weng et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PKC56RYJY3CKBY4NLXIWOZMU7LI3FV5V/), [pinned recovery artifact](https://github.com/Yutianrun/polarlac-timing-attack/tree/424c88cf44fa4330fa56ad19d275306d5c85692f), and [the PolarLAC team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JPI7NMTEE2PZMSUYOVCYC7YFVCRZQJQC/)

Reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §§3.3 and 3.7–3.8](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

Decapsulation re-encrypts the decrypted message for its Fujisaki--Okamoto check. The derived seed enters `sample_screened_poly`, whose spectral rejection loop repeats until a bound is met (`pke.c:30–42`). Its total rejection count `R` is therefore a deterministic public function of the secret-derived decrypted message, and execution time reveals that count. The generic statement that polar coding supports constant-time implementation (physical p. 4) is not contradicted; the relevant claim is that this implementation keeps constant-time control flow (§8.4, physical p. 39). The leaking rejection loop is data-dependent control flow.

The first artifact measured adjacent `R` classes about 9,000–10,600 cycles apart, but its attempted algebraic use of that coarse class recovered 0/512 coefficients. A later physical attack uses differential timing directly. On PolarLAC-Light it made 17,010,803 differential comparisons, each based on seven target/reference pairs (about 238 million decapsulation calls), recovered all 512 secret coefficients in 66.1 minutes, and used the recovered key to decrypt a fresh ciphertext. A second recorded run again recovered 512/512 coefficients.

### Follow-up Analysis

The PolarLAC team first confirmed the rejection-count channel while noting the earlier negative recovery result. It subsequently acknowledged the practical timing attack. Complete key recovery contradicts the explicit control-flow claim and is Critical under the classification policy. We validated the pinned source and both recorded recovery transcripts but have not independently rerun the 66-minute physical acquisition, so the status is Probable.

Constant-time fix (moderate): use fixed-work, message-independent sampling in the re-encryption path. The complete decapsulation, including reconstruction of its coins, must have a trace independent of the decrypted message and long-term key. This gives a Medium remediation floor; the demonstrated recovery and contradicted control-flow claim determine the higher Critical severity.

### Proposed fixes

The [PolarLAC team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JPI7NMTEE2PZMSUYOVCYC7YFVCRZQJQC/) (2026-10-04) says the team will make encryption constant-time by removing the data-dependent rejection sampling procedure. It names no replacement sampler or parameters. This records the proposal without assessing it.

### Reproducing

```sh
sh kem-30/reproduce_full_timing_recovery.sh
```

The wrapper fetches and hash-checks the pinned artifact, builds it, and validates both recorded complete-recovery runs and their fresh-ciphertext check. Set `NGCC_SLOW=1` to repeat the roughly 66-minute physical experiment; timing results depend on the host.

## kem-30-2: Secret-indexed LLR tables expose PolarLAC decoding through the cache

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference x86 and optimized x86/ARM implementations, all five parameter sets and both ARM hash families
Discovery: Trivial
Exploitation: Secret-dependent cache addresses in decapsulation; no key-recovery experiment supplied
Credit: Yamin Liu and Tianyuan Xie
Date: 2026-10-04
Original source: [PolarLAC team's PKC Forum acknowledgment](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/TEJHQONRU25BANZ2F24Q4CC2VRKEP4LH/)

PolarLAC computes each decoder log-likelihood ratio as `llr_table[centered + RATIO - 1]`, where `centered` comes directly from a decrypted coefficient (`poly.c:359–369` in the reference PolarLAC-512 tree). The table address therefore depends on secret-key and ciphertext data during decapsulation. The same lookup occurs in all 20 submitted `poly.c` copies.

The team confirms the cache leakage. No measured cache trace or candidate-specific recovery is public.

Constant-time fix (moderate, hence Medium): replace each 256-entry secret-indexed lookup with an oblivious lookup or an arithmetic LLR computation. Because this operation is repeated for every decoded coefficient, it is a material rewrite or slowdown rather than a small local mask.

### Proposed fixes

The team's response proposes replacing the lookup with an implementation having no secret-dependent memory access. This records the proposal without assessing it.

### Reproducing

```sh
python3 kem-30/reproduce_llr_cache_lookup.py
```

## kem-30-3: Reference and optimized PolarLAC fail cross-decapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized x86 implementations of all five PolarLAC parameter sets
Discovery: Moderate
Exploitation: Peers using different submitted implementations can derive different shared keys; no confidentiality attack is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-06
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/ZHRCGO32OGLDZZMUSU66ZPHTEJDNG3M7/)
Follow-up source: [PolarLAC team's 2026-10-11 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WNOO6XRQXQX2H3ROIC2TGRGHAYC7SEMY/)

The submitted reference and optimized x86 builds reproduce their own KATs but do not interoperate. The post reports failed cross-decapsulation in both directions on four seeds for each of Light, 128, 256, 512 and 512-Star. We independently built the 128-bit pair: each self-decapsulation agreed, while each cross-tree decapsulation returned a different key despite `rc=0`. Their public keys already diverge after the common 16-byte public seed. The submitted ARM KAT values match the reference values at all five sets, making x86 optimized the outlier; the underlying primitive or encoding discrepancy is not yet isolated. This is a key-agreement availability defect, not a key-recovery claim.

### Proposed fixes

The team reports unifying NTT-domain, sampling and serialization conventions and correcting inverse NTT, with cross-implementation tests on revised code. It says the revised and submitted formats must not be mixed. These changes are recorded without evaluation.

### Reproducing

```sh
python3 kem-30/reproduce_interop.py
```

The certificate compares the reference, x86 optimized and ARM KAT values in the SHA-256-pinned official archive. It does not rerun the cross-decapsulation experiment.

## kem-30-4: Reference PolarLAC-Light public-key decoding reads past its selector and the key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference x86 PolarLAC-Light; every other tree with a zero selector bounds its index, and PolarLAC-512* keys have no selector
Discovery: Moderate
Exploitation: A correctly sized malformed public key makes encapsulation read up to 31 bytes past the key; no disclosure shown
Credit: Hao Yan, Yuhang Cao, Yao Tong and Qiaosheng Zhang, Shanghai AI Laboratory, with GLM 5.3, Kimi 3.1 Pro and in-house model assistance
Date: 2026-11-22
Original source: [Hao Yan et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/IZOBU627BINPYTDVY6FOYDE6TKNKUFLL/)

The public key packs each coefficient of `b` modulo 257 as its low byte, plus one selector bit for each coefficient whose low byte is zero. Light has one selector byte per polynomial (`params.h:32`). The encoder refuses a ninth such coefficient (`poly.c:85`), but the reference Light decoder reads `selector[candidates >> 3]` for every zero low byte (`poly.c:98–116`, read at `:108`). It lacks the capacity check that the reference PolarLAC-128 decoder of the same format has. `kem_enc` checks only the key's total length (`KEM_AlgorithmInstance.c:156`) before decoding it (`pke.c:163`).

Extra zero low bytes in the first polynomial make the decoder read the second polynomial's bytes as selector bits. In the second polynomial, whose selector byte is the key's last byte, the reads go past the 530-byte key, by up to 31 bytes. Each byte read decides whether a coefficient decodes to 0 or 256, so it affects the ciphertext; recovering it is not shown.

Under AddressSanitizer, an honest key with 9 or 40 zero low bytes in its second polynomial gave a heap-buffer-overflow in `poly_decompress`, 0 bytes after the 530-byte key. The unmodified key and 40 zeros in the first polynomial ran cleanly, and so did the reference PolarLAC-128 build on all of these inputs. Honest keys never have more than eight such coefficients.

### Reproducing

```sh
sh kem-30/reproduce_light_selector.sh
```

## kem-30-5: Failed XOF allocations make PolarLAC's key generation, encapsulation and decapsulation return wrong results with success

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: PolarLAC-128, -256, -512, -512* and -Light, reference and optimized x86 implementations with the default SM3 backend (`-DBIT_USE_SHAKE=0`); the SHAKE backend does not allocate
Discovery: Moderate
Exploitation: If one fixed-size allocation in the contest `pseudoXOF` fails, `kem_keygen` returns 0 with a working key pair other than the specified one, `kem_enc` returns 0 with a ciphertext its recipient decapsulates to another key, or `kem_dec` returns 0 with a wrong key for an honest ciphertext; no use by an outsider is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #226](https://github.com/ngcc-dev/ngcc-harness/issues/226)

`PKE_KeyGen` expands its seed with `bit_xof` and ignores the result (`pke.c:114`; optimized `bit_xof_bytes`, `:148`). It then copies the public seed and `seed_se` out of the unwritten `expanded` buffer (`:115–116`). The matrix and ternary samplers decode their buffers after an unchecked `bit_xof128_stream_squeeze` (`sample.c:39`, `:58`), and `PKE_Encrypt` and `PKE_Decrypt` return `void`. In the SM3 backend both calls reach the contest `pseudoXOF`, which returns before writing when one of its two fixed-size allocations fails (`auxfunc.c:486`, `:493`). `kem_keygen`, `kem_enc` and `kem_dec` check the DRBG and their own KDF calls (`KEM_AlgorithmInstance.c:112–223`) but not the PKE, and return 0.

In all ten trees one failed allocation gave rc 0 in each operation. The seed-expansion failure gave a working key pair that differs from the one the same DRBG output produces; a noise-XOF failure in encapsulation gave a ciphertext its recipient decapsulated to another key; the same failure during decapsulation's re-encryption gave a wrong key for the honest ciphertext. Unfaulted controls agreed. Over 30 fresh processes per reference set, 61 of the 64 bytes of the faulted `seed_se` varied, and no public or fixed value appeared in it.

Every failing allocation is a fixed-size buffer in the contest helper, and each result gives nobody a usable key, hence Low.

Fix: Return the XOF status through `poly_generate_uniformQ`, `poly_generate_tenary`, `PKE_KeyGen`, `PKE_Encrypt` and `PKE_Decrypt`, and have the KEM functions clear their outputs and return an error, as they already do for the DRBG and the KDF.

### Reproducing

```sh
sh kem-30/reproduce_xof_status.sh
```

The script checks the cited lines and builds the ten x86 trees with the default backend and `malloc` wrapped; it fails one allocation in each of key generation, encapsulation and decapsulation and compares with an unfaulted control. It takes about 30 seconds.

## kem-30-6: Optimized x86 PolarLAC-Light and PolarLAC-512 ship wrong `llr_table` constants, causing decoder divergence from Reference and ARM

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized_Implementation/x86/POLARLAC-Light/poly.c and Optimized_Implementation/x86/POLARLAC-512/poly.c (and the code-identical embedded copy in CreTAKE kex-03-25); Reference_Implementation/x86, Optimized_Implementation/x86/POLARLAC-{128,256,512-Star}, and all ten Optimized_Implementation/ARM/{SHAKE,SM3} trees are not affected
Discovery: Moderate
Exploitation: Min-sum polar decoding is invariant to the 0.5x global scale factor in PolarLAC-512, but wrapped-Gaussian peak flattening near c=±64 (0.16% in Light, 1.31% in 512) causes live Decode_m and PKE_Decrypt divergence from Reference/ARM on identical ciphertexts (22/1,000 Light PKE_Decrypt, 10/10,000 Light Decode_m, 44/1,000 PolarLAC-512 Decode_m, and 141/1,000 PolarLAC-512 PKE_Decrypt on uniform [-125,125] vectors, plus bidirectional Gaussian boundary pass/fail flip witnesses; 0 mismatches when only llr_table is patched); an independent-coordinate density-evolution model predicts an honest DFR shift below 0.001 bits (without establishing the real joint-distribution failure rate), and no security or correctness-target violation is established
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; all-28-file audit, wrapped-Gaussian fit, min-sum homogeneity and peak-cusp analysis, Patched-Opt causal control, Gaussian boundary pass/fail witnesses and density-evolution DFR check by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #364](https://github.com/ngcc-dev/ngcc-harness/issues/364)

Auditing all 20 submitted `poly.c` files in `kem-30` (together with the 8 embedded PolarLAC `poly.c` copies in CreTAKE `kex-03`, 28 files in total) shows that exactly two `kem-30` files ship mismatched `llr_table` constants: `Optimized_Implementation/x86/POLARLAC-Light/poly.c:19` (indexed in `Decode_m` at `:629`, the same secret-indexed lookup noted as a cache channel in `kem-30-2`) and `Optimized_Implementation/x86/POLARLAC-512/poly.c:18` (lookup `:548`). In both files, 256 of the 257 table entries differ from `Reference_Implementation/x86/POLARLAC-{Light,512}/poly.c` (`:28/:347` and `:25/:369`), with only the zero entry at index 128 matching. All 18 other `kem-30` `poly.c` files—all five Reference x86 trees, Optimized x86 `POLARLAC-{128,256,512-Star}`, and all ten Optimized ARM `{SHAKE,SM3}` trees—and all 20 `polar.c` constant arrays match Reference identically (`0` diffs).

Fitting every table across all 28 files against the exact wrapped-Gaussian log-likelihood ratio `round(S · ln(P_wrap(c | 0) / P_wrap(c | 1)))` (`μ = 65` for `q = 257`, `μ = 193` for `q = 769`; maximum relative error `2.22 × 10^-16`, within IEEE-754 double rounding) establishes the provenance of both mismatches:

- **`POLARLAC-Light` (x86 Optimized):** `llr_table` is byte-for-byte identical to `POLARLAC-128`'s table (`σ = 14.3400`, scale `2^55`, peak `llr_table[64] = 36028797018963932 = 2^55 − 36`) instead of Reference/ARM `POLARLAC-Light` (`σ = 13.6200`, scale `2^55`, peak `36028797018963964 = 2^55 − 4`).
- **`POLARLAC-512` (x86 Optimized):** `llr_table` corresponds to `σ = 18.4281` with scale `2^52` (peak `4503599627370476 = 2^52 − 20`) instead of Reference/ARM `POLARLAC-512` (`σ = 13.3800`, scale `2^53`, peak `9007199254740983 = 2^53 − 9`). The same mismatched table appears in CreTAKE's code-identical embedded copy (`kex-03-25`).

Because `polar.c` implements min-sum Fast-SSC decoding (`f(a,b) = sign(a)sign(b)min(|a|,|b|)`, `g(a,b,u) = (-1)^u a + b`; spec §2.4 physical p. 9), which is strictly positively homogeneous, the `0.5×` global scale factor in `POLARLAC-512` has zero effect on decoding decisions. Divergence nevertheless occurs because wrapped-Gaussian folding near `c = ±64` flattens the peak relative to the linear slope near `c = 0` by `0.16%` in `POLARLAC-Light` and `1.31%` in `POLARLAC-512`, breaking proportionality across coordinates and changing min-sum comparison outcomes.

Testing `Decode_m` directly and `PKE_Decrypt` with `sk = 0, c1 = 0` bypasses the NTT, sampling, and serialization incompatibility of `kem-30-3`, proving this decoder defect persists independently of `kem-30-3`. On deterministic uniform `[-125, 125]` vectors:

- `POLARLAC-Light` diverges `22/1,000` in `PKE_Decrypt` (`0/1,000` and `10/10,000` in direct `Decode_m`);
- `POLARLAC-512` diverges `44/1,000` in `Decode_m` and `141/1,000` in `PKE_Decrypt`;
- **Causal control (`Patched-Opt`):** replacing only `llr_table` in Optimized `poly.c` with Reference's array reduces every divergence to `0/1,000` (`0/10,000` on the extended Light `Decode_m` sweep);
- **Clean control:** unmodified `POLARLAC-128` gives `0/1,000` on both `Decode_m` and `PKE_Decrypt` (and `POLARLAC-256` and `POLARLAC-512-Star` likewise ship Reference-identical tables).

To witness genuine pass/fail disagreement rather than pure-noise decoding failures, we tested 20,000 deterministic zero-message codewords with Gaussian noise near the decoding threshold in `PKE_Decrypt` (`sk = 0, c1 = 0`). Unmodified `POLARLAC-Light` at `σ = 39` (`14,076/20,000` Reference passes) produced `46` divergences including `1` Ref-ok/Opt-fail and `12` Opt-ok/Ref-fail flips; unmodified `POLARLAC-512` at `σ = 38` (`6,570/20,000` Reference passes) produced `1,865` divergences including `1` Ref-ok/Opt-fail and `2` Opt-ok/Ref-fail flips; `Patched-Opt` gave `0/20,000` divergences on both.

Separately from these measured boundary sweeps, an independent-coordinate discrete density-evolution model predicts an honest DFR shift below `0.001` bits across `POLARLAC-Light` and `POLARLAC-512` (spec §5.5 Table 3, physical p. 22 claims `2^-159` and `2^-324`). That independent-coordinate model does not establish the real joint-distribution failure rate of the shipped scheme, so it does not prove that no correctness target is violated, but it gives no indication of a correctness-target break; the finding is therefore filed as Low for cross-implementation decoder non-equivalence.

Fix: Copy the `llr_table` arrays from `Reference_Implementation/x86/POLARLAC-{Light,512}/poly.c` into `Optimized_Implementation/x86/POLARLAC-{Light,512}/poly.c` (and into the embedded copy in `kex-03-25`).

### Reproducing

```sh
sh kem-30/reproduce_opt_llr_table.sh
```

The script audits all 20 `kem-30` `poly.c` and `polar.c` files and verifies the wrapped-Gaussian fits and peak-flattening ratios, then builds a C differential harness for `POLARLAC-Light` (`Ref`, `Opt`, `Patched-Opt`), `POLARLAC-512` (`Ref`, `Opt`, `Patched-Opt`), and `POLARLAC-128` (`Ref`, `Opt` clean control) to reproduce the uniform `[-125, 125]` `Decode_m`/`PKE_Decrypt` divergences, the 20,000-trial Gaussian boundary pass/fail flips, and the `0`-mismatch `Patched-Opt` and `POLARLAC-128` controls. About 9 seconds.

## kem-30-7: Reference and ARM PolarLAC-512-Star inverse NTT wraps int16_t on indices 0..7, adding +114 mod 769

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: `Reference_Implementation/x86/POLARLAC-512-Star/ntt.c` and `Optimized_Implementation/ARM/{SM3,SHAKE}/POLARLAC-512-Star/{arm_mlwe_arith.h,ntt.c}` (and CreTAKE's embedded copy `kex-03-29`); `Optimized_Implementation/x86/POLARLAC-512-Star` `INTT_AVX2_Lazy` reduces intermediate sums and matches exact arithmetic on `0..7`; the four `q = 257` parameter sets (`Light`, `128`, `256`, `512`) do not wrap in practice
Discovery: Moderate
Exploitation: Deterministic `+114 mod 769` bias on indices `0..7` (`+228` on all-`768`) makes Reference and ARM deviate from exact $R_{769}$ arithmetic and silently fail cross-decapsulation against exact-INTT peers (`0/20` agreement, `rc = 0`); the bias cancels `500/500` in self-PKE (`20/20` self-KEM) and injecting `±114` on all 8 indices produces `0/2,000` `PKE_Decrypt` failures across all 10 configurations (no self-failure, DFR violation, or secret-dependent oracle)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-26
Original source: [GitHub issue #391](https://github.com/ngcc-dev/ngcc-harness/issues/391)

`kem-30-spec.pdf` §4.1 (Algorithms 8–10, physical p. 14 / printed p. 11) and §4.2 (Algorithms 11–13, physical p. 15 / printed p. 12) define `PolarLAC.PKE.CPA` over exact ring arithmetic in $R_q = \mathbb{Z}_{769}[x]/(x^{1024} + 1)$ (§5.5 Table 3, physical p. 22 claims `POLARLAC-512-Star` DFR $2^{-545}$).

In `Reference_Implementation/x86/POLARLAC-512-Star/ntt.c:107–133`, `mq_poly_intt` accumulates 7 butterfly stages (`len = 8..512`, summing 128 canonical `[0, 768]` coefficients output by `poly_accumulate_ntt_product` at `pke.c:70–78`) in unreduced `int16_t` (`a[j] = (t + a[j + len]);` at `:119`) before final Montgomery scaling `a[j] = fqmul(a[j], fn[127]);` (`fn[127] = 655`, `:18,130`), called for `v` in `PKE_Encrypt` (`pke.c:191`) and `su` in `PKE_Decrypt` (`pke.c:228`). (The same unreduced loop appears in `con_poly_intt` at `ntt.c:269–285`, inactive under default `-DRL_KEM_USE_CONJ_NTT_REJECTION=0`.) With $q = 769$, `QINV = -767`, $R = 2^{16} \equiv 171 \pmod{769}$, and $R^{-1} \equiv 9 \pmod{769}$, indices `0..7` have mean 128-term sum `49,152 > 32,767`, so every single `int16_t` wrap (`sum ∈ [32768, 98303]`) subtracts $2^{16} = R$ and shifts the output by $(-R \cdot 655 \cdot R^{-1}) \equiv -655 \equiv +114 \pmod{769}$ (`+228 mod 769` on a double wrap at `sum = 98304`, all 128 entries equal to `768`). Exact inclusion-exclusion over i.i.d. uniform `{0..768}` terms gives probability `1.663915 × 10^-11 = 2^-35.807` per index of zero wraps (`2^-32.807` union over 8 indices; `2^-31.807` over Enc+Dec; intermediate stage `len = 256` wraps with probability `2^-19.431`, which cancels at `len = 512` except with probability `2^-149.97`).

Both ARM backends (`Optimized_Implementation/ARM/{SM3,SHAKE}/POLARLAC-512-Star/{arm_mlwe_arith.h,ntt.c}`, byte-identical between `SM3` and `SHAKE`) explicitly implement 16-bit wrapping addition—`polarlac_neon_wrap_add_s16x8` via `vaddq_u16` (`arm_mlwe_arith.h:18–21`), `polarlac_neon_intt_group` (`:101–107`), scalar `polarlac_add_s16` via `(uint16_t)a + (uint16_t)b` (`ntt.c:38`), and `polarlac_scalar_intt_stage` (`:49`)—reproducing the Reference wrap so ARM matches Reference KATs. In contrast, `Optimized_Implementation/x86/POLARLAC-512-Star/ntt_avx2.c` reduces intermediate sums via `intt_core_extramod` (`:1093`, called in `INTT_AVX2_Lazy` at `:1208,1235,1260,1296,1305`) and matches exact $R_{769}$ on indices `0..7`.

Boundary tests (`sum = 32767, 32768, 49152, 65536, 98303, 98304`) across GCC and `/usr/bin/clang` (`-std=c99 -O2` and `-O3`, plus `-fwrapv`) all yield identical outputs: Reference and ARM scalar fallback (`-DPOLARLAC_FORCE_SCALAR_ARITH=1`) produce `200, 57, 413, 0, 200, 57` while exact arithmetic and `INTT_AVX2_Lazy` produce `200, 712, 299, 655, 86, 598` (diffs `0, 114, 114, 114, 114, 228`). Over 200 random canonical vectors, Reference shows `1600/1600` `+114 mod 769` diffs on `0..7` and `0` on `8..1023`, ARM scalar matches Reference with `0/204,800` diffs, and `INTT_AVX2_Lazy` matches exact arithmetic with `0/1,600` diffs on `0..7` (its remaining diffs on `8..1023` stem from the separate `kem-30-3` NTT domain/twiddle mismatch). Healthy `q = 257` controls (`POLARLAC-Light`, `-128`, `-256`, `-512`) have `0/200` wraps each (`P(wrap) = 257^-128 = 2^-1024.7`), and non-default `con_poly_intt` on 500 ternary polynomials had `0/500` wraps.

In end-to-end Reference `POLARLAC-512-Star` builds (`-std=c99 -O2 -DBIT_USE_SHAKE=0 -DRL_KEM_USE_CONJ_NTT_REJECTION=0`), 500 PKE trials gave `self_ok = 500/500`, `vwraps = 4000/4000`, and `suwraps = 4000/4000` (the `+114` bias cancels in `v - su`). Over 20 KEM trials (`--wrap=mq_poly_intt`, Ref vs Exact-INTT), ciphertexts diverge in 4 bytes starting at offset `2458 = C1_LEN_BYTES` (`c2[0..7]`), with `rr = 20/20` and `ee = 20/20`, while `re_bad = 20/20` and `er_bad = 20/20` (all `kem_dec` return `0` via silent FO implicit rejection).

Unlike `kem-41-8` (ZEN-256, Medium), where `poly_intt` wraps caused honest self-decapsulation failures at `2^-19` with a secret-dependent reaction, `POLARLAC-512-Star` suffers **no** self-failure or DFR break: in `POLARLAC-512-Star/poly.c`, bit `0` modulates to `-192` and bit `1` to `+192` (`RATIO = 385`), so an uncancelled `±114` shift does not cross the single-bit hard-decision boundary `0` (78-unit margin). Injecting `delta = +114` and `-114` simultaneously into `k = 1, 2, 3, 4, 8` indices of `0..7` inside `PKE_Decrypt` (`--wrap=Decode_m`) produced **`0/2,000` decoding failures** across all 10 configurations (`20,000` trials total). With no self-failure, no DFR violation, and no confidentiality impact, this is a pure spec-deviation and cross-implementation interoperability defect (Low). It is distinct from `kem-30-3` (which reported cross-tree KAT mismatches without isolating root causes and treated x86 Opt as the sole outlier because ARM matched Reference), proving instead that Reference and ARM `POLARLAC-512-Star` KATs themselves deviate from $R_{769}$.

Fix: Accumulate butterfly sums in `int32_t` or reduce modulo `RL_KEM_Q = 769` before `int16_t` overflow in `Reference_Implementation/x86/POLARLAC-512-Star/ntt.c:119` (and `con_poly_intt`) and in both `Optimized_Implementation/ARM/{SM3,SHAKE}/POLARLAC-512-Star/{arm_mlwe_arith.h,ntt.c}` backends, and regenerate `POLARLAC-512-Star` KATs to match exact $R_{769}$ arithmetic.

### Reproducing

```sh
sh kem-30/reproduce_polarlac512star_intt_wrap.sh
```

The script audits the Reference, ARM (`SM3`/`SHAKE` byte-identity), and Optimized x86 sources, verifies the exact rational `+114`/`+228 mod 769` modular bias and wrap probabilities, tests boundary and 200-vector `mq_poly_intt` diffs across GCC, `/usr/bin/clang`, ARM scalar fallback, and x86 `INTT_AVX2_Lazy`, checks `q = 257` controls, and runs the 500-trial PKE, 20-trial Ref-vs-Exact KEM, and 20,000-trial `Decode_m` error-injection DFR controls. About 5 seconds.
