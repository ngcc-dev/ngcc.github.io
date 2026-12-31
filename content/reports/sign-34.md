<!-- synchronized report: sign-34/report.md -->
Candidate: YuanYang.DSA
Family: Lattice-based (NTRU hash-and-sign)
Archive: [YuanYang.DSA.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/YuanYang.DSA.zip) (SHA-256: `1eb45f24ad8f7ff25db923479c6500f273aee8b2470d76339030fed8d96b5b31`)

## sign-34-1: Wrong perturbation covariance leaks secret-basis information

Severity: High
Status: Confirmed
Layer: Implementation
Affected: YuanYang.DSA-512, -1024, and -2048 reference and optimized implementations
Discovery: Non-trivial
Exploitation: Key-dependent transcript distinguisher from a few thousand signatures; complete key recovery not demonstrated
Credit: Kris Kwiatkowski <contact@amongbytes.com>
Date: 2026-09-22
Original source: [ngcc-harness PR #2](https://github.com/ngcc-dev/ngcc-harness/pull/2), superseded by [PR #3](https://github.com/ngcc-dev/ngcc-harness/pull/3)
Follow-up source: [Xiong and Wang's YuanYang.DSA analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/)

The specification represents the NTRU basis vectors as columns and requires perturbation covariance `Sigma_p = sigma^2 I - B_hat B_hat^*`. The implementation's `sigma_p_set_slot()` instead subtracts `B_hat^* B_hat`, the Gram matrix of those basis vectors. Since the two matrix products differ for this non-normal basis, the intended cancellation fails and leaves secret-dependent variance and cross-covariance in every signature.

For each Fourier slot, the diagonal leakage predicts `Var(s1)=sigma_eff^2-|g|^2+|F_hat|^2` and the opposite deviation in `Var(s2)`. The off-diagonal covariance combines with that difference to expose an approximation to the slotwise ratio `f/g`. The public-data reproducer decodes only published signature bytes and never reads the secret key. On an independently generated YuanYang-512 key, 4,000 signatures produced a 7.4-sigma dispersion and a 2.23-fold slot-variance spread; a spherical control produced 1.0 sigma and a 1.08-fold spread. The faulty source is byte-identical across all three parameter sets.

This confirms substantial key-dependent leakage and invalidates the claimed spherical-transcript simulation. It does not yet recover `(f,g)` or forge a signature: the proposed final rank-one module-lattice recovery has not been implemented, and the observed ratio estimate retains a systematic error floor. The implementation must subtract `B_hat B_hat^*`, and the repaired sampler must be revalidated statistically.

### Follow-up Analysis

Zhenyu Xiong and Mingsheng Wang's [2026-09-30 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/) independently identifies the transposed covariance product and shows that it combines with the separate YuanYang.DSA-512 wide-sampler defect described below. The follow-up strengthens the public-signature leakage evidence, but does not complete the key-recovery step for this covariance defect by itself.

### Reproducing

```sh
make -C sign-34 exploit
sign-34/reproduce_transcript_leak sign-34/lib/libyuanyang-512.so 4000
```

The same run also prints a separate public-key packing witness. Its
4,000-signature count is needed by this statistical test, not by the encoding
check.

## sign-34-2: Non-injective public-key packing creates key aliases

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: YuanYang.DSA-512, -1024, and -2048 public-key encodings
Discovery: Moderate
Exploitation: Trivial transformation of an aliasable packed block
Credit: Kris Kwiatkowski <contact@amongbytes.com>
Date: 2026-09-22
Original source: [ngcc-harness PR #2](https://github.com/ngcc-dev/ngcc-harness/pull/2), superseded by [PR #3](https://github.com/ngcc-dev/ngcc-harness/pull/3)

The implementation packs four coefficients as a fixed-width radix-`q` integer but never rejects integers at least `q^4`. Decoding uses repeated reduction modulo `q`, so adding `q^4` to any block with sufficient encoding slack changes the byte string while recovering exactly the same four coefficients.

For the 512, 1024, and 2048 sets, the block widths are 46, 49, and 52 bits and unused codeword fractions are approximately 25.70%, 28.38%, and 22.71%. The boundary words `0` and `q^4` decode to the same coefficient tuple in every set. The runtime witness alters an actual YuanYang-512 public key and confirms that its bytes differ while the same signature verifies under both encodings.

This is not an EUF-CMA forgery, because the mathematical public key is unchanged. It breaks canonical key identity and can defeat systems that fingerprint, pin, compare, or hash serialized public keys. Decoding must reject each packed block unless it is strictly below `q^4`, or re-encode and compare the complete public-key byte string.

### Reproducing

```sh
make -C sign-34 exploit
sign-34/reproduce_transcript_leak sign-34/lib/libyuanyang-512.so 4000
```

## sign-34-3: Wrong wide-sampler constant leaks secret-basis information through signature means

Severity: High
Status: Confirmed
Layer: Implementation
Affected: YuanYang.DSA-512 reference and optimized implementations
Discovery: Non-trivial
Exploitation: Strong public-signature leakage with a candidate-specific key-recovery route; complete recovery is simulated, not executed
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's YuanYang.DSA analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/)

The YuanYang.DSA-512 RCDT and specification use a wide integer Gaussian of standard deviation `4 eta = 4.104`. Both submitted implementations instead set the fixed-point rejection exponent to `1/(2(16 eta)^2)`. The submitted Q20.43 constant is `0x3ccc24a85`, or `0.00185539045`; the constant for `4 eta` is `0x3ccc24a84f`, or `0.02968624724`. The 1024- and 2048-dimensional sets use the correct scale and are unaffected by this finding.

The erroneous rejection step leaves the one-dimensional sampler with mean about `0.458` rather than zero. That bias passes through the secret Gram root and gives the public signature coefficients a large, key-dependent mean. At 400,000 signatures per test key, the reporters' own-key regressions have slopes `0.102 +/- 0.011` and `0.113 +/- 0.010`, close to the predicted `0.458/4`, while cross-key controls remain near zero. Correcting only the wide-sampler constant removes the mean signal.

The recovered quantity approaches the secret autocorrelation `f fbar + g gbar`. Fouque, Kirchner, Tibouchi, Wallet, and Yu, [ePrint 2019/1180](https://eprint.iacr.org/2019/1180), give a polynomial-time full-key recovery once that autocorrelation is exact. The reporters estimate coefficient-wise recovery at roughly `2^35` signatures, but that scale is a simulation corresponding to about 400 core-days of victim signing; they did not execute the complete recovery. This is therefore High rather than Critical.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/) proposes setting the exponent constant to `0x3ccc24a84f`, regenerating `yuanyang_large_zero_berexp[]` for `4 eta`, and adding signature mean and variance self-tests to the KAT suite. This section records the proposal without evaluating it.

### Reproducing

The local certificate checks both submitted source trees and the two fixed-point factors:

```sh
python3 sign-34/reproduce_sampler_constants.py
```

The pinned public experiment recompiles isolated copies, compares the submitted and corrected samplers, and runs the public-signature mean test. It needs Python with NumPy; 20,000 signatures show the mean, while 400,000 are needed for the reported approximately ten-sigma secret regression.

```sh
PYTHON_BIN=python3 sh sign-34/reproduce_sampler_mean.sh 20000
```

## sign-34-4: The Delta2 rejection test makes returned signatures depend on a secret quadratic form

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: YuanYang.DSA-512 and -2048 reference implementations (executed); the same clamp and sign reversal in the -1024 reference and all three optimized implementations (source)
Discovery: Moderate
Exploitation: Increased signing retries and a measured secret-dependent selection of returned signatures, using the signer's own quadratic form; no public estimator, key recovery or forgery demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with AI assistance; output-distribution extension by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-30
Original source: [Xiong and Wang's YuanYang.DSA analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/)

Both YuanYang.DSA-512 implementations encode `fpr_yuanyang_inv_2sqrsigma_sig` as `3701747757852`, or approximately `0.42084` in Q20.43. For `sigma_sig = 69.76`, `1/(2 sigma_sig^2)` is approximately `0.000102744`, raw value `0x35de15c3`. The reference implementation applies the larger constant directly (`sign.c:325`), making its exponent 4096 times too large. The optimized implementation compensates for this constant by shifting the product right by 12 bits (`sign.c:311`).

In the reporters' isolated reference-code comparison, correcting this factor lowers Delta2 rejection from about 10.6% to 1.4% per completed signature. Other sampler corrections change the input distribution and its final rejection rate, so this comparison is not a general performance prediction.

Reclassified on 2026-10-17 from Low to Medium. This record previously stated that the optimized implementation is not affected and that no output-distribution failure was demonstrated. Both statements were wrong.

The second rejection step of Sample must remove the covariance error left by the rounded Gram root. Equation (4) in Section 4.2.2 (physical p. 16) and Algorithm 10, line 12 (p. 18) set `Delta2 = (1/C) exp(+x^T T x / (2 sigma_sig^2))` with `x = z - c` and `T ~ Sigma_delta/sigma^2`. Since `Sigma_delta` is indefinite, the factor must be applied for both signs of the quadratic form. The submitted code departs from this in three ways. `yuanyang_sign_ntt_delta2_weight()` returns zero whenever the dot product is not positive (`if (dot_cmp <= 0) ... return fpr_zero`, reference `sign_ntt.c:1254–1270`, `:1231–1247` and `:1209–1225` for 512, 1024 and 2048; optimized `:1221–1237`, `:1210–1226` and `:1197–1213`). `delta2_probability_ntt()` then returns `fpr_expm_p62(exponent) * weak_inv_C` (reference `sign.c:325–327`), which is `exp(-w)/C`: the sign of the exponent is reversed. Finally, the weight is scaled by `2^(LOGD-1) = d/2` (`sign_ntt.c:1274`, and the corresponding lines in every tree). Combined with each set's exponent constant, the implemented exponent is `2^20` times the specified one in the 512 reference implementation, `2^8` times in the 512 optimized implementation, and `1/8` times in the 1024 trees. In the 2048 reference implementation it is not a fixed multiple: 15% of evaluations exceed 1, and those below 1 average about `10^4` times the specified value.

The implemented test therefore accepts every candidate with `x^T G x <= 0` with probability `1/C`, and rejects candidates with `x^T G x > 0` far more often than the specification allows, where `G = Sigma_delta/sigma^2` is secret. Because `x` is the signature vector up to sign, acceptance selects on a secret quadratic form of the returned signature. On instrumented copies of the reference trees, whose first signature is byte-identical to the prebuilt libraries, the implemented acceptance probability was 0.666 for `q > 0` against 0.985 for `q < 0` at YuanYang.DSA-512 (2,000 signatures), and 0.668 against 0.969 at -2048 (1,000 signatures). The specification gives about 0.985 and 0.969 for both signs. The share of returned signatures with `q < 0` rose from 0.746 among candidates to 0.808 (z = 6.4) at 512, and from 0.685 to 0.761 (z = 5.2) at 2048. The same statistics under the form of an unrelated key stayed flat: acceptance 0.903 against 0.906 and 0.881 against 0.852, with returned shares unchanged (z = -0.6 and -0.4). Every honest signature verified.

The output of Sample is therefore not close to the target Gaussian, and the Rényi term `R_a(Sample || D)` of Theorem 5.2 is not near 1 per query. The losses printed in Table 4 (p. 30) for `C_s ~ 2^80` repetitions do not cover the submitted signer. At 1024 and in the 512 optimized implementation the specified correction, whose exponent is of order `10^-6` per signature, is dropped for negative forms and mis-scaled for positive ones. That residue is again far above what the bound tolerates over `2^80` queries, but it is too small to measure in a short run.

The leak was measured as a key-dependent distinguisher using the secret `G`. A public-only estimator of `Sigma_delta` from signatures was not built, and no route from `Sigma_delta` (the rounding residue of the Gram root) to `(f, g)` is known. The optimized trees were analysed from source and not executed, and the source of the 2048 exponent scale was measured but not traced to one line.

### Proposed fixes

The [original post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FMDKNMFRD7Q74TF5U5ZEA2P2XA3YII7S/) proposes dividing the reference Delta2 exponent constant by `2^12` together with correcting the perturbation covariance. This section records the proposal without evaluating it.

### Reproducing

```sh
python3 sign-34/reproduce_sampler_constants.py
sh sign-34/reproduce_delta2_selection.sh
```

`sign-34/reproduce_sampler_mean.sh` also prints the public package's pinned 400,000-signature isolated Delta2 comparison after its fresh sampler run.

The second script checks the clamp and `exp(-w)` lines in all six trees, builds instrumented copies of the three reference trees in a temporary directory, checks each copy's first signature against `sign-34/lib/libyuanyang-*.so`, and signs 2,000, 100 and 1,000 messages (about 75 seconds). Its controls are honest verification, rejection of mutated signatures and changed messages, and the flat unrelated-key form; `NGCC_LONG=1` signs 6,000, 1,000 and 3,000 messages.

## sign-34-5: An unsalted 256-bit prehash permits signature transfer at the higher levels

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: YuanYang.DSA-1024 and -2048 reference and optimized implementations
Discovery: Trivial
Exploitation: About 2^128.24 SM3 evaluations at 50% collision success, one signing query, then a fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The specification hashes a fresh salt before the message and public key (§4.2.1). The submitted YuanYang.DSA-1024 and -2048 reference and optimized trees instead compute `seed = SM3(M || h)` *before* choosing the signature salt, and then derive the challenge only from `salt || seed` (for example `Implementations/Reference_Implementation/yuanyang-2048/common.c:33–54`, `sign.c:583–615`, `vrfy.c:116–127`, with matching paths in the other trees). Here `h` is the fixed public key. Two equal-length messages colliding in the 256-bit SM3 output therefore yield the same challenge under **any** salt. Obtain one signature on either message and reuse it on the other; verification has no way to distinguish them.

A birthday search reaches 50% collision probability after about 2^128.24 evaluations, below the 256- and 512-bit claims of the 1024- and 2048-dimensional sets. The 512-dimensional set targets 128 bits and is excluded. This is an analytic attack against the submitted message-binding order, not a full-size collision search carried out here; the source and hash width determine the bound even if the later challenge XOF is ideal.

### Reproducing

```sh
python3 sign-34/reproduce_prehash_ceiling.py
```

The certificate checks both implementation families and the salt-after-prehash data flow, then computes the birthday bound.

## sign-34-6: The 1024 and 2048 sets reuse the 512 set's Delta1 normalisation constant

Severity: Medium
Status: Proof gap
Layer: Implementation
Affected: YuanYang.DSA-1024 and -2048 reference and optimized implementations
Discovery: Moderate
Exploitation: Source certificate of the wrong constant; the statistical effect is not measured, and no key recovery or forgery is demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

The first rejection step of Sample, Delta1, removes the centre-dependent normalisation that RingSamp introduces. Algorithms 12 and 13 (Section 4.2.2, physical p. 19) multiply by `1 + (2cos(2 pi c) - 2)/(r^-1 + r + 2)` with `r = exp(-2 pi^2 eta^2)`, and Table 3 (p. 26) sets `eta = 1.026`, `0.974` and `0.928` for the three sets. The specification calls this "the correction that permits the hybrid sampler to operate under the weak-smoothness condition" (p. 16). `theta_div_q62()` (reference `sign.c:101–118`) evaluates `1 + (cos - 1) * theta_den[0]`, so `theta_den[0]` must equal `2/(r^-1 + r + 2)` for the set's own `eta`.

Every tree stores `YY_FPR_Q62_RAW(0x0000000207f55527)` (reference `fpr.h:557–558` for 512 and `fpr.h:560–561` for 1024 and 2048; optimized `fpr.h:610–611`, `609–610` and `609–610`). That is exactly the value for `eta = 1.026`. The 1024 and 2048 sets require `0xfd29fe7a9` and `0x58fc3fbbe8`, so they apply only 12.8% and 2.3% of the specified correction. The same `fpr.h` files encode the RingSamp width `inv_2sqreta` with the correct per-set `eta`, and the 512 constant is exact, which places the error in this one copied constant.

The sampled vectors therefore keep an uncorrected centre-dependent factor of up to about `5e-8` (1024) and `3e-7` (2048) per coordinate, of the same order as the smoothness slack `epsilon = 2^-26` and `2^-23.5` in Table 3. Theorem 5.2 and Table 4 (p. 30) bound the sampler's Rényi divergence with orders `a_p = 1908.6` and `168.7` over `C_s ~ 2^80` samples on the assumption that this factor has been removed. The proof for these two sets no longer covers the implemented sampler, and the query range that remains covered has not been computed. The per-signature effect is far too small to measure in a short experiment.

### Reproducing

```sh
python3 sign-34/certify_theta_constant.py
```

The certificate parses all six `fpr.h` and `sign.c` files, recomputes the required constant from Table 3's `eta`, and cross-checks `eta` against each tree's own RingSamp constant and `2r` against Table 3's `epsilon`. The 512 trees serve as the matching control; it runs in well under a second.

## sign-34-7: The presampler's zero-centred sampler branches on each perturbation coefficient's sign

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: YuanYang.DSA-512, -1024 and -2048, reference and optimized implementations; recovery simulated at -512 only
Discovery: Moderate
Exploitation: A local per-call branch or cache trace reveals the sign of every perturbation coefficient; a simulated perfect trace over 10,000 signatures approximates f f* + g g*, without an exact value, key, forgery or measured channel
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-08
Original source: [GitHub issue #153](https://github.com/ngcc-dev/ngcc-harness/issues/153)

The presampler (Algorithm 11, physical p. 18) draws the 2d perturbation coefficients x from SamplerZ(0, Lη) (reference `sign.c:164,168`). In `sampler_zero` a zero sign bit returns `-z0` at once (reference 512 `sampler.c:422`); otherwise the code loads `yuanyang_large_zero_berexp[z0]` (`:441`), a 47-entry table over six cache lines, and runs the early-exit `berexp_compare` (`:236–257`). The trace thus shows whether x ≤ 0 or x ≥ 1. All six trees share this code. GCC 15.2 and Clang 21 at `-O2`, and the optimized `-Ofast -march=native -flto` build, keep a `bt`/`jae` branch around a scaled-index load.

Since s1 ≈ (A00 x0 + y0)/L plus noise independent of x0, and key expansion sets |A00(ω)|² = σ² − 1 − |f(ω)|² − |g(ω)|² per Fourier slot (`keygen/perturbation.c:91–98`, `:199–202`), correlating s1 with the signs estimates f f* + g g*. In a perfect-trace simulation on the unmodified 512 reference, 10,000 signatures gave non-constant correlations of 0.990 (A00), 0.981 (A11) and 0.991 (f f* + g g*, RMSE 3.6), against 0.04 for an unrelated key. At 400,000 signatures the error levels off at 1.3 per coefficient with the scale fitted to the key, and at 1.5 even given x itself. Key recovery from f f* + g g* ([ePrint 2019/1180](https://eprint.iacr.org/2019/1180)) needs the exact value; none was obtained.

No attacker-visible channel was measured. In isolation a call returning x ≥ 1 takes 6.6 cycles longer (per-call SD about 11); the reporters found that whole-signature timing does not resolve single signs. The -1024 and -2048 sets were checked by source and machine code only. With no measured channel, no exact recovery and a local constant-time repair, this is Low.

Fix: select the outcome with masks, read the threshold by a masked scan of the whole table, and make `berexp_compare` consume all eight bytes.

### Reproducing

```sh
sh sign-34/reproduce_sampler_zero_sign.sh
NGCC_LONG=1 sh sign-34/reproduce_sampler_zero_sign.sh
```

The script checks the six trees' source and machine code, then signs 10,000 messages (about 90 s; `NGCC_LONG=1`: 100,000, about 11 min) while recording only the branch outcome. Controls: honest verification, an unrelated key, and s1 against the x1 signs.

## sign-34-8: Delta1 takes its cosine from a polynomial for cos(c) on the unreduced centre, not cos(2πc)

Severity: Medium
Status: Proof gap
Layer: Implementation
Affected: YuanYang.DSA-512, -1024 and -2048, reference and optimized implementations
Discovery: Moderate
Exploitation: Honest-signing measurement of a centre-dependent Delta1 error of order 10^-7 per sampling attempt; bounded through the sampler's internal state, Theorem 5.2 loses more than one bit beyond Table 4 after about 2^34, 2^37 and 2^41 signing queries; no observable bias, key recovery or forgery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-09
Original source: [GitHub issue #154](https://github.com/ngcc-dev/ngcc-harness/issues/154)
Follow-up source: [GitHub issue #241](https://github.com/ngcc-dev/ngcc-harness/issues/241)

The first rejection step of Sample, Delta1, removes the centre-dependent normalisation that RingSamp introduces. Algorithms 12 and 13 multiply by `1 + (2cos(2πc) − 2)/(r^-1 + r + 2)`, and Algorithm 13, step 2 computes `a ← cos(2πc)` (Section 4.2.2, physical p. 19); the specification calls this the correction that lets the hybrid sampler work under the weak-smoothness condition (p. 16). `theta_div_q62()` takes its cosine from `fpr_cos_2pi_q62()` (reference `sign.c:101–117`, call at `:113`; optimized `sign.c:102,111` at 512 and `:88` at 1024 and 2048).

`fpr_cos_2pi_q62()` (reference `fpr.c:466–477`, optimized `fpr.c:468–479`, the same code in all six trees) squares the raw centre into an unsigned Q2.62 word and evaluates a Taylor polynomial of cos(x) (`fpr.c:350`, Horner step `:379`). There is no 2π factor and no reduction modulo 1: it returns cos(c) for 0 ≤ c < √2 and unrelated values for negative centres and once c² ≥ 2, where the square wraps and the Horner step overflows. On 4,000,001 centres in [−2000, 2000] it misses cos(2πc) by more than 0.01 for 99.5%, by up to 3, while the same file's `fpr_cos_2pi()` stays within 1.4·10^-12. The reference and optimized trees return different wrong values.

In honest signing with the unmodified reference trees at their Makefile flags, 97.7–99.0% of calls have |c| > √2, and at 512 about 43% return more than 1, which clamps the factor to 1. Per sampling attempt the cosine error shifts ln Delta1 by a centre-dependent amount with standard deviation 5.9·10^-8, 8.8·10^-8 and 1.2·10^-7 at 512, 1024 and 2048. At 512, where the stored constant is exact, the specified correction itself varies with standard deviation 4.2·10^-8. Theorem 5.2 and Table 4 (p. 30) bound the sampler's Rényi divergence over `C_s ~ 2^80` samples assuming this factor is removed, so the proof does not cover the implemented sampler at any set. The rejection rate moves by about 10^-6 per attempt, every signature verifies, and an effect of this size is far too small to measure.

Extended on 2026-12-12: Algorithm 10 restarts on the Delta1 test, so the implemented Sample is the one with the exact cosine reweighted by e^u/E[e^u], where u is the per-attempt change in ln Delta1 from the cosine alone, both terms with the stored denominator `theta_den[0]`, and ln R_a = (ln E[e^{au}] − a ln E[e^u])/(a − 1) ≈ a·Var(u)/2. Over the sampler's internal state, which bounds Theorem 5.2's output divergence r_p from above, the measured standard deviations give log2 R_ap of 5.5·10^-11, 1.1·10^-11 and 1.8·10^-12 per sample at Table 4's orders 21592.9, 1908.6 and 168.7 (physical p. 30), while Table 4's loss_p values allow 4.0·10^-26, 4.4·10^-25 and 3.2·10^-24 over C_s ≈ 2^80. The G3→G4 hop therefore loses more than one bit beyond Table 4 after about 2^34.0, 2^37.1 and 2^41.3 signing queries (2^39.5, 2^38.7 and 2^41.3 at the best order), and at Table 4's orders it is vacuous after 2^40.9, 2^44.6 and 2^48.4 (2^55.3, 2^55.5 and 2^55.8 at the best order). These figures ignore the specified sampler's own divergence and are not the key-dependent output divergence; a flat-prior model of the output marginal still ends coverage at about 2^51–2^59.

Fix: evaluate cos(2πc) on the reduced centre, as `fpr_cos_2pi` does.

### Reproducing

```sh
sh sign-34/reproduce_theta_cosine.sh
NGCC_LONG=1 sh sign-34/reproduce_theta_cosine.sh
```

The script tests `fpr_cos_2pi_q62` from all six trees, built with their Makefile flags, against cos(2πc), with `fpr_cos_2pi` as the control. It then links the unmodified reference trees with a read-only `--wrap` recorder and signs 300, 150 and 100 messages; the first signature must match an unwrapped build and every signature must verify. For each set it also prints the signing-query count after which Theorem 5.2, with the measured error, loses more than one bit beyond Table 4. It takes about 16 seconds; `NGCC_LONG=1` signs 2,000, 1,000 and 500 messages (about 40 seconds).

## sign-34-9: `fill_rand_doubles` discards `prng_get_bytes` errors in `yuanyang_pairgen`, hanging key generation or returning a subfield key on RNG failure

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted YuanYang.DSA trees ({Reference,Optimized}_Implementation × yuanyang-{512,1024,2048}) when built with the documented OS-RNG mode (without -DYUANYANG_FORCE_SOFTWARE_RANDOMNESS) or linked against a fallible external RBG callback; default Makefile builds force software drng.c, whose get_random_number allocates no memory and cannot fail, and sig_sign is not affected
Discovery: Trivial
Exploitation: Initial RNG failure causes sig_keygen to spin indefinitely at 100% CPU across all six trees (verified via SIGALRM on both Reference/Optimized fallible-RBG builds and Optimized OS-RNG builds under getrandom=EIO or EAGAIN, and ENOSYS when /dev/urandom also fails; the public witness exercises EIO); in yuanyang-1024 (two 1,024-byte refills per trial), a mid-stream failure after refill #1 can return sig_keygen()==0 with a working, publicly recognizable key pair confined to the half-degree maximal real subfield (seed=3800, 1/20,000 trials in the triage sweep), and failure after refill #3 returns 0 reusing trial-1 phases (3/20 seeds in the default witness, 4/20 in the triage sweep); sig_sign returns YUANYANG_BADARG cleanly across all refill-failure positions
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; Optimized Makefile default-macro audit, mid-stream yuanyang-1024 subfield-key discovery (seed=3800), full sig_sign failure sweep and patched control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #365](https://github.com/ngcc-dev/ngcc-harness/issues/365)

All six submitted trees (`Reference_Implementation/yuanyang-{512,1024,2048}` and `Optimized_Implementation/SIG-YuanYang_DSA-x86-Performance Optimization Version/yuanyang-{512,1024,2048}`) share a byte-identical `keygen/pairgen.c`. Its helper `fill_rand_doubles()` (`:21–30`) returns `void` and discards the `int` status of `prng_get_bytes()` (`:25`), and `yuanyang_pairgen()` invokes it inside an unbounded `for (;;)` loop (`:103–191`, call at `:120`). `keygen/keygen.c` checks `prng_status(&rng)` before entering `yuanyang_pairgen()` (`:80–81` in 512/2048, `:79–80` in 1024) and propagates `rc = yuanyang_pairgen(...)` (`:91–94` / `:90–93`), but never re-checks `prng_status(&rng)` after `yuanyang_pairgen()` returns `0`.

Reachability depends on the RNG backend. In the default submission builds, `drng.c:get_random_number()` (`:322–325`) calls stack-only `SM3_DRNG_Generate()` (`:260–315`), which performs zero dynamic allocations and unconditionally returns `DRNG_SUCCESS` (`0`); moreover, the shipped Optimized `Makefile` (`:2–4, 19–21`) sets `-DYUANYANG_FORCE_SOFTWARE_RANDOMNESS` in both `CFLAGS` and `GENERIC_CFLAGS` (`prng_uses_system_randomness() == 0`). However, Optimized `prng.c` (`:6–19`), `Optimized/.../README.md` (`:32`), and Section 6.4 / Table 7 of the specification (physical p. 36) explicitly document and support the OS-RNG production build without that macro, where `prng_refill()` (`:69–72`) latches `YUANYANG_BADARG` (`-3`) with no fallback and `sysrng.c` (`:74–98`) fails immediately on any `getrandom()` error other than `EINTR`/`ENOSYS` (falling back to `/dev/urandom` only on `ENOSYS`). Ignoring `prng_get_bytes()` errors in `fill_rand_doubles()` directly violates YuanYang.DSA's own fail-closed PRNG contract (`Optimized prng.c:8–10`).

The discarded error triggers two failure modes:

- *Initial RNG failure (`fa=0`, all six trees):* `tmp_buff` remains all zero (`rand_buff = 0.0`), yielding constant `f = [round(YYKG_LOWER_RADIUS), 0, …, 0]` (`49`, `63`, or `83`) and `g = 0`. This passes `round_coefficients()`, `eval_at_one_is_even_mod2()`, and every FFT slot norm check, failing exclusively `norm_sq < YYKG_NORM_FG_MIN` (`pairgen.c:185`: `2401 < 2840`, `3969 < 5076`, `6889 < 9000`) and spinning forever at 100% CPU (`SIGALRM` exit `124`, verified across all six trees with fallible RBG wrappers and on Optimized OS-RNG builds under `getrandom` `EIO` or `EAGAIN`, and under `ENOSYS` when the `/dev/urandom` fallback at `sysrng.c:87` also fails with `EACCES`; the public witness checks `EIO`).
- *Mid-stream RNG failure in `yuanyang-1024`:* `prng.buf.d` holds 1,024 bytes while `yuanyang-1024` draws 2,048 bytes (two refills) per trial. If refill #1 succeeds and refill #2 fails (`fa=1`), `tmp_buff[1024..2047]` stays zero, forcing `theta_x = theta_y = 0` so `f_fft` and `g_fft` are purely real. While 19,999 of 20,000 seeds in the triage sweep reject and hang, `seed=3800` passes every check in both Reference and Optimized `yuanyang-1024`, returning `sig_keygen() == 0` with a working signing/verifying key pair confined to the half-degree maximal real subfield (`f[k] = −f[1024−k]`, `g[k] = −g[1024−k]`, and `h[k] + h[1024−k] ≡ 0 mod 4481` for all `k = 1..511`, with `f[512] = g[512] = h[512] = 0`), publicly detectable from `pk` alone. If failure occurs after refill #3 (`fa=3`), trial 2 retains trial 1's `(theta_x, theta_y)` and can return `sig_keygen() == 0` reusing trial 1's phases (`3/20` seeds in the default witness's 64-byte LE sweep `0..19`, all verified at `calls=4` after refill #3 fails with `17/20` hanging; `4/20` seeds in the triage sweep). In `yuanyang-512` (1,024 bytes = one refill per trial), every failure hangs; in `yuanyang-2048`, 0 passes were observed across 500–5,000 trials at `fa=1..3`.

Controls confirm the defect is isolated to `pairgen.c`: `sig_sign` returns `YUANYANG_BADARG` (`-3`) across complete refill-failure sweeps (`fa=0..49` on 512, `0..101` on 1024, `0..35` on 2048, and Optimized OS-RNG `EIO`) with zero hangs and zero silent `rc=0` returns. Patching `fill_rand_doubles()` to return the `int` status of `prng_get_bytes()`, propagating errors out of `yuanyang_pairgen()`, and re-checking `prng_status(&rng)` in `keygen/keygen.c` yields byte-identical keys on `fa=-1` and immediate `rc=-3` (`<0.5 ms`) on `fa=0,1,2`, `seed=3800` at `fa=1`, `20/20` seeds at `fa=3`, and Optimized OS-RNG `EIO` (as well as `ENOSYS` with `/dev/urandom` `EACCES`). Because triggering the fault requires an OS-RNG failure or fallible external RBG callback, the finding is Low.

Fix: make `fill_rand_doubles()` return the `int` status of `prng_get_bytes()`, check it immediately at `pairgen.c:120` (returning `rc` on failure), and check `prng_status(&rng)` after `yuanyang_pairgen()` returns in `keygen/keygen.c`.

### Reproducing

```sh
sh sign-34/reproduce_pairgen_rng_fail.sh
```

The script checks `keygen/pairgen.c` byte-identity and cited lines across all six trees, then builds unmodified and patched copies of Reference `yuanyang-1024` (`-DNGCC_KATS -Wl,--wrap=get_random_number`) and Optimized `yuanyang-512` in documented OS-RNG mode (without `-DYUANYANG_FORCE_SOFTWARE_RANDOMNESS`, with an `LD_PRELOAD` `getrandom()` `EIO` shim). It confirms byte-identical normal keys (`fa=-1`), initial-failure hangs (`SIGALRM` exit `124`) vs patched `rc=-3`, the `yuanyang-1024` `fa=1` `seed=3800` maximal-real-subfield key (`h_sym=f_sym=g_sym=511/511`, `[512]=0`, working sign/verify) vs patched `rc=-3`, `fa=3` phase reuse (`3/20` `rc=0` at `calls=4`, `17/20` hang vs `20/20` `rc=-3` patched), and clean `sig_sign` `rc=-3` controls. It takes about 6 seconds.

## sign-34-10: The Delta2 weight dot product branches on the sign of each secret operand on every signature

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: YuanYang.DSA-512, -1024 and -2048 reference and optimized (including AVX2) implementations (all six trees)
Discovery: Moderate
Exploitation: Secret-dependent zero-check and sign branches execute twice per coefficient (2d sign bits of the secret-key Jacobi map applied to public err = (-s1, -s2) on every returned signature); no timing channel or key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #386](https://github.com/ngcc-dev/ngcc-harness/issues/386)

Every signing attempt evaluates the Delta2 quadratic-form weight in `yuanyang_sign_ntt_delta2_weight()` (`sign_ntt.c`), accumulating the dot product `err0 · action0 + err1 · action1` over `i = 0 .. d − 1` into separate unsigned 128-bit positive and negative accumulators via `dot_add_i32_i64()` (or `dot_add_i64_i64()` in Reference `yuanyang-2048`). For each pair `(a, b) = (err[i], action[i])`, the helper executes an early-return zero check `if (a == 0 || b == 0)` and a sign branch `if (sign)` choosing whether to add `|a|·|b|` to `neg` or `pos`. Because `err0 = lattice0_ntt = v0` and `err1 = lattice1_ntt − challenge = v1 − challenge` (`sign.c:405–408` in Optimized 512), and an accepted signature outputs `s1 = −v0` and `s2 = challenge − v1` (`sign.c:516–517`) with `s2` publicly reconstructed during verification (`vrfy.c:69–79`), the vector `err = (−s1, −s2)` is public on every returned signature. By contrast, `action = (action0, action1)` is computed by the Jacobi recurrence from `Sigma_delta`, which is stored in the secret key (`5,632` of `15,584` bytes in `yuanyang-512`). Whenever `err[i] ≠ 0`, both the zero check on `action[i]` and the sign branch on `(err[i] < 0) ^ (action[i] < 0)` directly branch on secret-key-derived values.

The defect is present across all six submitted trees, including the AVX2 path because `sign_ntt_avx2.c:35` `#include`s `sign_ntt.c` directly (note that Optimized `yuanyang-2048` uses `dot_add_i32_i64` at `:129`, correcting issue #386's table; only Reference `yuanyang-2048` uses `dot_add_i64_i64` at `:135`):

| Tree | Helper (`sign_ntt.c`) | Zero-check / sign branch lines | Call sites | AVX2 include |
| --- | --- | --- | --- | --- |
| Reference 512 | `dot_add_i32_i64` `:133` | `:145`, `:152` | `:1250–1251` | — |
| Reference 1024 | `dot_add_i32_i64` `:135` | `:147`, `:154` | `:1227–1228` | — |
| Reference 2048 | `dot_add_i64_i64` `:135` | `:147`, `:154` | `:1205–1206` | — |
| Optimized 512 | `dot_add_i32_i64` `:127` | `:134`, `:141` | `:1217–1218` | `sign_ntt_avx2.c:35` |
| Optimized 1024 | `dot_add_i32_i64` `:129` | `:136`, `:143` | `:1206–1207` | `sign_ntt_avx2.c:35` |
| Optimized 2048 | `dot_add_i32_i64` `:129` | `:136`, `:143` | `:1193–1194` | `sign_ntt_avx2.c:35` |

Disassembly (`objdump -d -l`) of Optimized `yuanyang-512` built with the submitted Makefile flags (`-Ofast -march=native -flto` with `-DYUANYANG_HAVE_AVX2_IMPL=1`) confirms conditional jumps (`test`/`je` at `sign_ntt.c:134` and `cmp`/`je` at `:141`) in the compiled AVX2 path. Under Valgrind 3.26 memcheck on an AVX2 build (`-Ofast -march=x86-64-v3 -flto`, since Valgrind 3.26 rejects host AVX-512 `%zmm` instructions emitted by `-march=native`), marking the `5,632`-byte `Sigma_delta` tail of `sk` undefined produces **2,040 errors** (`1,019` zero-check + `1,019` sign + `2` `u128_cmp`) under both GCC 15.2 and Clang 21.1.8, against `0` errors unmarked and `1` error on a planted undefined-branch control. Reference `yuanyang-512` at `-O2` hits `:145`/`:152` under both compilers (`2,040` errors in Clang 21.1.8; `2,040` errors in `dot_add_i32_i64` + `u128_cmp` plus `div_pow2_i64_rne` at `sign_ntt.c:734` in GCC 15.2). Replacing `dot_add_i32_i64()` with a branch-free masked accumulation and `u128_cmp()` with a borrow-based comparison (plus masked clamping of the weight in `yuanyang_sign_ntt_delta2_weight()`) eliminates all `2,040` `sign_ntt.c` memcheck errors (`0` in `dot_add_i32_i64` and `u128_cmp`, leaving only the single downstream Delta2 scalar clamp/acceptance decision outside `sign_ntt.c`) and yields byte-identical 561-byte verifying signatures. The two `u128_cmp` errors belong to the single-bit Delta2 sign decision already analyzed in `sign-34-4` and are cleared by the same fix.

YuanYang.DSA makes no constant-time claim, no timing or microarchitectural channel was measured, and no recovery of `Sigma_delta` or `(f, g)` from the `2d` sign bits has been demonstrated. Because the fix is local and branch-free and no attack is shown, this finding is Low.

Fix: accumulate `prod & neg_mask` into `neg` and `prod & ~neg_mask` into `pos` unconditionally without the zero-check or sign branches in `dot_add_i32_i64`/`dot_add_i64_i64`, and compute `u128_cmp` and the nonpositive weight clamp without secret-dependent branches.

### Reproducing

```sh
sh sign-34/reproduce_delta2_dot_branch.sh
NGCC_LONG=1 sh sign-34/reproduce_delta2_dot_branch.sh
```

The script verifies the exact source lines across all six trees (including `sign_ntt_avx2.c:35`), builds Optimized `yuanyang-512` at the submitted `-Ofast -march=native -flto` flags to confirm conditional jumps at `sign_ntt.c:134` and `:141` via `objdump -d -l`, and builds unmodified and branch-free patched copies at `-Ofast -march=x86-64-v3 -flto` (`-DYUANYANG_HAVE_AVX2_IMPL=1`) for Valgrind memcheck across modes 0 (`0` errors), 9 (`1` planted error), and 1 (`2,040` errors unmodified vs `0` errors in `sign_ntt.c` patched, with byte-identical verifying 561-byte signatures). `NGCC_LONG=1` also checks x86-64 Clang on Optimized `yuanyang-512` and both GCC and Clang on Reference `yuanyang-512` at `-O2`. It takes about 30 seconds (`NGCC_LONG=1`: about 65 seconds).

## sign-34-11: Reference signing NTT normalizers `qntt_norm_i32` and `q2_norm_i32` compile to secret-dependent branches at shipped `-O2` flags

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: YuanYang.DSA-512, -1024 and -2048 reference implementations at shipped GCC `-O2` (and Reference Clang `-O2`/`-O3` for `q2_norm_i32`); shipped Optimized builds (`-Ofast -fopenmp -march=native -flto` and `GENERIC_CFLAGS` `-Ofast -march=x86-64`) auto-vectorize both normalizers branchlessly (Optimized trees branch only under non-shipped `-O2`)
Discovery: Moderate
Exploitation: Local branch traces on secret signing polynomials (`z1`, `z2`, `x0`, `x1`, `centered_L`, and rejected-attempt `err0`/`err1`) in `qntt_norm_i32` and `q2_norm_i32` during reference signing; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #505](https://github.com/ngcc-dev/ngcc-harness/issues/505)

All six YuanYang.DSA trees define signed-branching 32-bit NTT normalizers `qntt_norm_i32` (`ntt.c:106/101/106` Ref, `:110/105/105` Opt, included by `ntt_avx2.c:30`) and `q2_norm_i32` (`sign_ntt.c:62/64/64` Ref, `:56/58/58` Opt, included by `sign_ntt_avx2.c:35`) directly beside already-present branchless 64-bit companions `qntt_norm_i64` (commented `"Plus, it's constant time."`) and `q2_norm_i64`. During signing, `qntt_encode_i32` calls `qntt_norm_i32` on strictly secret vectors `z1`, `z2`, `x0`, `x1`, and `centered_L` (plus `err0`/`err1`), while `crt_precompute_i32` calls `q2_norm_i32` on `(x0, x1)`, `(centered0_L, centered1_L)`, and `(err0, err1)` (in a `(f, g, F, G)`-only taint run, `q2_norm_i32` hits `sign_ntt.c:1198–1199` via `delta2_probability_ntt` on `err0`/`err1`, which are secret on rejected attempts and public `(-s1, -s2)` on accepted signatures, whereas full signing also passes strictly secret `x0`/`x1` and `centered0_L`/`centered1_L` at `sign_ntt.c:1074–1075,1098–1099` on every attempt).

**Scope correction vs issue #505:** Issue #505 reported all six trees including Optimized AVX2 by compiling the Optimized tree with non-shipped `-O2`. Auditing the exact shipped Makefiles shows a sharp split:

- **Shipped Reference trees (affected):** All three Reference Makefiles ship GCC `-std=c99 -O2` (matching the uniform harness `-O2`). Disassembly (`objdump -d -l`) confirms conditional jumps in both `qntt_encode_i32` (`qntt_norm_i32`, `js`/`jge`) and `crt_precompute_i32` (`q2_norm_i32`, `jbe`) across `512`, `1024`, and `2048`. Reference Clang 21.1.8 (`-O2`, plus `-O3` in separate audit-matrix runs) eliminates `qntt_norm_i32` branches but still branches in `q2_norm_i32`.
- **Shipped Optimized trees (not affected at shipped flags):** All three Optimized builds ship GCC `-std=c99 -Ofast -fopenmp -march=native -flto -fomit-frame-pointer` (and `GENERIC_CFLAGS` `-Ofast -march=x86-64`). At both shipped Optimized flag sets, GCC auto-vectorizes both `qntt_norm_i32` and `q2_norm_i32` branchlessly across `512`, `1024`, and `2048` (`0` conditional jumps in `objdump`, `0` Valgrind contexts; separate audit-matrix runs confirmed Optimized Clang `-O2`/`-Ofast` and Reference GCC `-O3` also report `0/0`). Optimized trees exhibit branches in these two helpers only when rebuilt at non-shipped `-O2`.

Under Valgrind 3.26 Memcheck on `yuanyang-512` tainting only `(f, g, F, G)` in `sk` (untainted controls reported `0` errors across the full audit matrix; the standalone witness runs untainted controls on shipped Reference GCC `-O2` and Optimized GCC `-Ofast`):

- Reference GCC `-O2` (shipped): `8` `qntt_norm_i32` + `4` `q2_norm_i32` contexts.
- Reference Clang 21.1.8 `-O2`: `0` `qntt_norm_i32` + `4` `q2_norm_i32` contexts.
- Optimized GCC `-Ofast -fopenmp -march=x86-64-v3 -flto` (shipped Opt flags): `0` `qntt_norm_i32` + `0` `q2_norm_i32` contexts.
- Optimized GCC `-O2` (non-shipped): `8` `qntt_norm_i32` + `4` `q2_norm_i32` contexts.

Delegating `qntt_norm_i32` to `qntt_norm_i64((int64_t)x)` and `q2_norm_i32` to `q2_norm_i64((int64_t)x)` on Reference `yuanyang-512` (GCC `-O2`) eliminates all `qntt_norm_i32` and `q2_norm_i32` Valgrind contexts (`0 + 0`) while emitting byte-identical verifying 561-byte signatures. Distinct from `sign-34-7`, `sign-34-10`, and `sign-34-12` (different module and shipped-tree scope). YuanYang.DSA makes no constant-time claim, no physical timing channel or key recovery has been demonstrated, and the fix is a local one-line delegation per helper -> Low.

Fix: Delegate `qntt_norm_i32(x)` to `qntt_norm_i64((int64_t)x)` in `ntt.c` and `q2_norm_i32(x)` to `q2_norm_i64((int64_t)x)` in `sign_ntt.c` (or replace both with the same branchless mask reduction used in `*_i64`).

### Reproducing

```sh
sh sign-34/reproduce_ref_ntt_norm_branches.sh
```

The standalone witness audits `qntt_norm_i32`, `q2_norm_i32`, their branchless `*_i64` companions, AVX2 includes, and Makefiles across all six trees, compares GCC `objdump -d -l` across `512`/`1024`/`2048` (confirming conditional jumps in Reference `-O2` vs `0/0` in shipped Optimized `-Ofast -fopenmp -march=native -mavx2` and `GENERIC_CFLAGS` `-Ofast -march=x86-64`), and runs Valgrind Memcheck on `yuanyang-512` across untainted controls (`0` on shipped Reference GCC `-O2` and Optimized GCC `-Ofast`), shipped Reference GCC `-O2` (`8 + 4`), optional Reference x86-64 Clang `-O2` when available (`0 + 4`), shipped Optimized GCC `-Ofast -fopenmp -march=x86-64-v3 -flto` (`0 + 0`), non-shipped Optimized GCC `-O2` (`8 + 4`), and patched Reference GCC `-O2` (`0 + 0`, byte-identical 561-byte verifying signature). The additional Reference Clang `-O3`, Optimized Clang `-O2`/`-Ofast`, Reference GCC `-O3`, and extra untainted controls were established in separate audit-matrix runs. It takes about 51 seconds.

## sign-34-12: GCC compiles `fpr_to_q63` and `berexp` clamps to secret-dependent branches across all reference and optimized builds

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: YuanYang.DSA-512, -1024 and -2048 reference (`-O2`) and optimized (`-Ofast -fopenmp -march=native -flto`) builds under GCC (all six trees); Clang 21.1.8 (`-O2`/`-O3`/`-Ofast`) compiles both helpers branchlessly
Discovery: Moderate
Exploitation: Local branch traces on secret RingSamp centers (`berexp`) and secret Delta2 exponents (`delta2_probability_ntt` -> `fpr_expm_p62` -> `fpr_expm_p63` -> `fpr_to_q63`) across all six GCC-built trees; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #506](https://github.com/ngcc-dev/ngcc-harness/issues/506)

Unlike `sign-34-11`, GCC emits secret-dependent conditional jumps across **all six** Reference and Optimized YuanYang.DSA trees (`512`, `1024`, and `2048`) at their exact shipped Makefile flags (`-std=c99 -O2` for Reference and `-std=c99 -Ofast -fopenmp -march=native -flto -fomit-frame-pointer` for Optimized, as well as `-O2`/`-O3` in separate audit-matrix runs) in two floating-point/sampler helpers executed during signing:

- **`fpr_to_q63` (`fpr.c:271–283` across all six trees):** checks `if (y <= 0)` (`:276`) and `if ((uint64_t)y >= YUANYANG_FPR_ONE_RAW)` (`:279`). Signing reaches `fpr_to_q63` on **two** secret paths: (1) `berexp` -> `fpr_expm_p63` on secret RingSamp centers `hat1` and `c1_prime` (`4` Valgrind contexts), and (2) `delta2_probability_ntt` -> `fpr_expm_p62` -> `fpr_expm_p63` on secret Delta2 exponents whenever `weight > 0` (`2` Valgrind contexts).
- **`berexp` negative clamp (`sampler.c:275/272/268` Ref, `:279/277/273` Opt):** executes `if (fpr_lt(x, fpr_zero)) { x = fpr_zero; }` on secret RingSamp exponents (`2` Valgrind contexts).

Disassembly (`objdump -d -l`) across all three sizes confirms conditional jumps at `fpr.c:276`, `fpr.c:279`, and the `sampler.c` clamp in both Reference GCC `-O2` and Optimized GCC `-Ofast -fopenmp -march=native`, as well as in a full LTO-linked Optimized `yuanyang-512` binary (`-Ofast -fopenmp -march=native -flto -fomit-frame-pointer`: `fpr.c:276` ×2, `fpr.c:279` ×2, `sampler.c:279` ×1).

Under Valgrind 3.26 Memcheck on `yuanyang-512` tainting only `(f, g, F, G)` in `sk` (untainted controls reported `0` errors across the full audit matrix; the standalone witness runs untainted controls on shipped Reference GCC `-O2` and Optimized GCC `-Ofast`):

- Reference GCC `-O2` (shipped): `6` `fpr_to_q63` (`4` via `berexp` + `2` via `delta2_probability_ntt`/`fpr_expm_p62`) + `2` `berexp` clamp contexts.
- Optimized GCC `-Ofast -fopenmp -march=x86-64-v3 -flto` (shipped Opt flags): `6` `fpr_to_q63` (`4` via `berexp` + `2` via `delta2_probability_ntt`/`fpr_expm_p62`) + `2` `berexp` clamp contexts.
- Clang 21.1.8 (`-O2` Reference and `-Ofast` Optimized in the witness when available, plus `-O3` Reference, `-O2` Optimized, and `cmovb`/`cmovg` disassembly in separate audit-matrix runs): `0` `fpr_to_q63` + `0` `berexp` clamp contexts.

Replacing the clamps in `fpr_to_q63` and `berexp` with arithmetic bit-masking protected by a compiler barrier (`__asm__ volatile("" : "+r"(mask))`) on Reference `yuanyang-512` (GCC `-O2`) reduces both `fpr_to_q63` and `berexp` clamp contexts to `0/0` while emitting byte-identical verifying 561-byte signatures. Distinct from `sign-34-7` (`sampler_zero`), `sign-34-10` (`dot_add_i32_i64`), and `sign-34-11` (NTT normalizers). Because YuanYang.DSA makes no constant-time claim, no physical timing channel or key recovery has been demonstrated, and the patch is local, this finding is rated Low.

Fix: Replace the `if (y <= 0)` and `if ((uint64_t)y >= YUANYANG_FPR_ONE_RAW)` checks in `fpr_to_q63` (`fpr.c:276,279`) and `if (fpr_lt(x, fpr_zero))` in `berexp` (`sampler.c`) with sign-mask selection guarded by an optimization barrier so GCC does not re-introduce conditional jumps.

### Reproducing

```sh
sh sign-34/reproduce_gcc_fpr_berexp_branches.sh
```

The standalone witness audits `fpr_to_q63`, the `berexp` clamp, and both callers across all six trees, verifies conditional jumps via GCC `objdump -d -l` across all six trees at shipped Reference GCC `-O2` and Optimized GCC `-Ofast -fopenmp -march=native -fomit-frame-pointer` (plus full LTO-linked Optimized `yuanyang-512` with `-flto`), and runs Valgrind Memcheck on `yuanyang-512` across untainted controls (`0` on shipped Reference GCC `-O2` and Optimized GCC `-Ofast`), shipped Reference GCC `-O2` (`6 + 2`), shipped Optimized GCC `-Ofast -fopenmp -march=x86-64-v3 -flto` (`6 + 2`), optional x86-64 Clang controls when available (Reference Clang `-O2` `0 + 0` and Optimized Clang `-Ofast -fopenmp-simd -march=x86-64-v3 -flto` `0 + 0`), and patched Reference GCC `-O2` (`0 + 0`, byte-identical verifying 561-byte signature). The additional GCC `-O2`/`-O3` flags, Clang `-O3` Reference / `-O2` Optimized builds, Clang `cmovb`/`cmovg` disassembly, and extra untainted controls were established in separate audit-matrix runs. It takes about 48 seconds.

## sign-34-13: Actual `Sample` coverage for Theorem 5.2 is unevaluated; an external Gaussian benchmark gives `C_s p / Q_s < 1` for Table 4 at 1024 and 2048

Severity: Medium
Status: Proof gap
Layer: Design
Affected: YuanYang.DSA specification §5.1 Theorem 5.2 and Tables 3–4 for 1024 and 2048, read alongside §3.4's explicit `2^80`-signature security claim and §5.2's statement that the reduction is not used to drive parameter choice; the related `keygen/security_loss.c:257` `c_s` input to the ProfileLoss key filter is common to Reference and Optimized files within each parameter set, but is not an operational signing-attempt cap
Discovery: Moderate
Exploitation: No actual `Sample` acceptance probability, `p_Sample,beta` bound, Theorem 5.2 coverage conclusion, or attack is established. As an external idealized benchmark only, a continuous iid-Gaussian chi-square calculation gives `p = 0.98186097` (1024) and `p = 0.81650319` (2048), hence Table 4 `C_s p / Q_s = 0.98953176` and `0.81655302` at `Q_s = 2^80`. The specification does not state this continuous model: §4.3 says only that Sample outputs are "morally Gaussian", and §5.2 expressly says that the reduction is not used to drive parameter choice. The benchmark therefore proves neither an internal Table 4 inconsistency nor actual theorem vacuity; it shows that the qualitative Gaussian discussion does not evaluate the actual-Sample and retry-aware coverage needed to relate Theorem 5.2 to the concrete table
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #542](https://github.com/ngcc-dev/ngcc-harness/issues/542)

Algorithm 8 performs norm rejection at step 8 and then an outer compression-retry loop at steps 9–10 (`sign-34-spec.md:583–598`). Theorem 5.2 is in §5.1 and defines `p_Sample,beta` as the **minimum over trapdoor bases and challenges** of the actual `Sample` output's norm-acceptance probability (`:1129–1133`). Its proof equates norm successes with answered signing queries (`:1146–1154`) even though the outer compression retry can require additional samples. Table 4 sets `Q_s = 2^80` and `C_s = 2^80 + 2^73` for 1024 and `2^80 + 2^66` for 2048 (`:1334–1340`) and prints final bit-security figures. Section 5.2 then says, explicitly, "we do *not* use the reduction itself to drive the choice of parameters" (`:1349–1354`). The unresolved issue is therefore the relationship between Theorem 5.2 and the concrete security table, not a claim that attack-cost parameter selection is forbidden.

The registered witness evaluates only an **external, idealized continuous iid-Gaussian chi-square benchmark**. Its second, continuity-corrected chi-square calculation is not a discrete-Gaussian convolution, and neither calculation is a model stated by Table 4 or the specification. Under that external benchmark, Table 4's ratios are below one for both 1024 and 2048; the hardcoded `c_s = 2^80 + 2^77` gives a ratio above one for 1024 but below one for 2048. These numbers are a sensitivity comparison, not evidence of actual `p_Sample,beta`, actual Theorem 5.2 coverage, or a sufficient repair.

The minimum requires precise treatment in both directions. An empirical average over generated keys cannot lower-bound the specification's minimum over bases and challenges. Conversely, any valid fixed pair `(B_0, c_0)` satisfies `p_Sample,beta <= p(B_0, c_0)`, so one actual-`Sample` experiment with a one-sided Clopper–Pearson upper bound `U` would establish `p_Sample,beta <= U` at the stated confidence. No such actual-`Sample` pair or confidence bound has been evaluated here, and the continuous proxy is not one. Even with such an upper bound, actual theorem vacuity would still require the retry-aware binomial/query accounting rather than only comparing `p` with `Q_s / C_s`.

The same `c_s` assignment appears in `keygen/security_loss.c:257` in Reference and Optimized files within each parameter set. It is used to compute ProfileLoss and to accept a key only when `loss <= YUANYANG_SL_LOSS_BOUND`; that threshold is parameter-specific (`3.8`, `22.0`, and `128.0` for 512/1024/2048 at `security_loss.c:24`, with acceptance at `:304`), not a universal 128 and not a signing-attempt cap. The previously reported ProfileLoss repair percentages, `507.96–508.87` / `503.43`-bit figures, actual-theorem-vacuity claims, attribution of a stated continuous model to Table 4, and claim that `C_s > Q_s / p_norm` is a minimum valid repair are withdrawn: the displayed loss formulas do not reproduce Table 4, Table 4 prints 2048 `loss_u = 128` and final security `515`, and the outer compression retry was not included in that repair model.

`Medium / Proof gap / Design` records a substantive candidate-specific proof/concrete-parameter coverage gap whose concrete attack consequence is unresolved. `High` is not supported on the current evidence because no actual-`Sample` upper bound, query-range shortfall, or well-supported path to a claim violation has been established. This is not a demonstrated attack and does not justify Critical.

Fix: Either evaluate actual `Sample` acceptance over valid bases and challenges, using fixed-pair upper bounds where sufficient and including both norm and compression retries in the query accounting, before presenting Table 4 as reduction-backed concrete coverage; or explicitly separate §5.2's attack-cost parameter choice from Theorem 5.2 and withdraw any implication that the theorem certifies the table's final bit-security figures. Derive any sufficient `C_s` or ProfileLoss filter only after that evaluation, and correct Table 3's `sigma_sig` and repetition entries accordingly.

### Reproducing

```sh
sh sign-34/reproduce_table4_cs_norm_budget.sh
```

The standalone witness checks the common `c_s` assignment and Reference/Optimized file equality within each parameter set, verifies the relevant specification passages (including the qualitative Gaussian wording and §5.2's non-reduction parameter methodology), and evaluates the external continuous chi-square benchmark and `C_s p / Q_s` ratios for 512, 1024, and 2048. It prints `BENCHMARK-ONLY`, not a theorem certificate. It evaluates no actual `Sample` pair, computes no lower or upper bound on the actual `p_Sample,beta` minimum, and establishes no theorem coverage, attack, sufficient repair, or final bit-security conclusion.

## sign-34-14: Clang compiles `fpr_q62_clamp01` into secret-dependent conditional branches across all reference and optimized builds

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: YuanYang.DSA-512, -1024 and -2048 reference (`-O2`, `-O3`) and optimized (`-O2`, `-O3`, and shipped `-Ofast -march=native -flto`) builds under Clang 21.1.8 (all six trees); GCC 15.2 (`-O2`, `-O3`, `-Ofast`) compiles the helper branchlessly
Discovery: Moderate
Exploitation: Local branch traces on secret trapdoor Gaussian sampler centers (`hat1` and `c1_prime`) inside `ring_samp` -> `theta_div_q62` -> `fpr_q62_clamp01` across all six Clang-built trees; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #556](https://github.com/ngcc-dev/ngcc-harness/issues/556)

Every signing attempt invokes `ring_samp` (`sign.c:142` Ref, `:136` Opt-512, `:112` Opt-1024/2048) twice — first on `hat1` (`sign.c:402` Ref, `:374` Opt-512, `:350` Opt-1024/2048) and then on `c1_prime` (`sign.c:503` Ref, `:390` Opt-512, `:366` Opt-1024/2048) — to sample discrete Gaussian lattice points around secret centers derived from `(f, g, F, G)` and the secret perturbation. For each coefficient, `ring_samp` calls `theta_div_q62(center[u])` (`sign.c:116` Ref, `:115` Opt-512, `:91` Opt-1024/2048), which clamps the raw fixed-point ratio `delta` into `[0, 1]` via `fpr_q62_clamp01(fpr_q62 x)` (`fpr.h:622` Ref-512, `:625` Ref-1024/2048; `:675` Opt-512, `:674` Opt-1024/2048) before passing the probability into the Bernoulli/exponential rejection path (`sampler.c`, `sign_ntt_avx2.c`). Compounded by `sign-34-8` (missing range reduction in `fpr_cos_2pi_q62`), `delta` takes values both below `0` and above `1` during honest signing.

`fpr_q62_clamp01` is written with `if (x.v <= 0)` and `if (x.v > YUANYANG_FPR_Q62_ONE_RAW)` statements and exhibits the exact compiler mirror of `sign-34-12` (where GCC branched on `fpr_to_q63` and `berexp` while Clang was branchless):

- **Clang 21.1.8 (affected across all `6 / 6` trees):** At `-O2` (shipped Reference / harness optimization level) and `-O3`, Clang inlines `fpr_q62_clamp01` into `ring_samp` with **2 conditional jumps** (`test %rax,%rax; jg` and `cmp %rbx,%rax; jl`) across all six Reference and Optimized trees (`yuanyang-512`, `-1024`, `-2048`). Even at the shipped Optimized flags (`-Ofast -march=native -flto -fomit-frame-pointer -DYUANYANG_HAVE_AVX2_IMPL=1`, tested under Valgrind with `-march=x86-64-v3`), Clang retains **1 conditional jump** (`jl` on `x.v < 0`, converting only the upper clamp to `cmov`) across all three Optimized trees.
- **GCC 15.2.0 (unaffected):** Across `-O2`, `-O3`, and shipped Optimized `-Ofast -fopenmp -march=native -flto`, GCC if-converts both bounds to `cmp; cmovg` with **`0` conditional jumps** in all six trees.

Under Valgrind 3.26 Memcheck on `yuanyang-512` tainting only `(f, g, F, G)` in `sk` (`0` errors on untainted controls across Reference and Optimized builds):

- Reference Clang 21.1.8 `-O2`: **`4` `fpr_q62_clamp01` contexts** (`2` jumps × `2` `ring_samp` call sites, `2,048` branch events).
- Optimized Clang 21.1.8 `-Ofast -march=x86-64-v3 -flto`: **`2` `fpr_q62_clamp01` contexts** (`1` `jl` jump × `2` call sites, `1,024` branch events).
- Reference GCC 15.2 `-O2` (and Optimized GCC `-Ofast -flto`): **`0` `fpr_q62_clamp01` contexts**.
- Patched Reference Clang 21.1.8 `-O2` (arithmetic sign-shift masks guarded by `__asm__ __volatile__("" : "+r"(...))`): **`0` `fpr_q62_clamp01` contexts**, producing byte-identical verifying 561-byte signatures.

YuanYang.DSA makes no constant-time claim, no physical timing measurement or key recovery has been demonstrated, and the fix is local to `fpr_q62_clamp01`, keeping severity Low.

Fix: Replace the `if (x.v <= 0)` and `if (x.v > YUANYANG_FPR_Q62_ONE_RAW)` checks in `fpr_q62_clamp01` (`fpr.h`) with arithmetic sign-mask clamping guarded by a compiler optimization barrier so Clang cannot lower either bound into a conditional branch.

### Reproducing

```sh
sh sign-34/reproduce_clang_fpr_clamp01_branch.sh
```

The standalone witness verifies `fpr_q62_clamp01` and the `theta_div_q62` -> `ring_samp` call chain across all six trees, checks `objdump -d -l` disassembly across all six Reference and Optimized trees under Clang (`-O2`, `-O3`, and Optimized `-Ofast -march=x86-64-v3` plus full `-flto`) and GCC (`-O2`, `-O3`, `-Ofast`), and runs Valgrind Memcheck on `yuanyang-512` confirming `0` untainted errors, `4` `fpr_q62_clamp01` contexts on Reference Clang `-O2`, `2` on Optimized Clang `-Ofast -flto`, `0` on Reference GCC `-O2`, and `0` on the mask-barrier-patched Reference Clang `-O2` build (with byte-identical verifying 561-byte signatures). It takes about 5 seconds.
