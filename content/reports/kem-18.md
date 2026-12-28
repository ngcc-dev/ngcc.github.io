<!-- synchronized report: kem-18/report.md -->
Candidate: LoongKEM
Family: Lattice (LWE)
Archive: [LoongKEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/LoongKEM.zip) (SHA-256: `a6e5070647a40e7de1bf6e5b085dc1d6423c003a409864fdb303d87f881cec0b`)

## kem-18-1: Partial rejection mask leaks the candidate shared secret

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all four parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

The decapsulator ORs ciphertext-byte differences into an arbitrary nonzero byte and negates that byte directly to form a selection mask. Except for the value `0x01`, this does not produce the required `0xff` mask. Invalid-ciphertext output is consequently a bitwise mixture of the candidate and fallback keys.

For all four parameter sets, changing ciphertext byte 1 by `0x80` produced an output retaining all seven low bits of every byte of the valid shared secret. Byte 0 is not a universal witness: at the 128- and 256-bit levels it produces only a partial mixture, while it works at the 384- and 512-bit levels. The byte-1 result was reproduced across ten independent key generations per parameter set.

An attacker modifies the IND-CCA challenge ciphertext and compares the retained positions with the challenge key. Agreement distinguishes the real key from a random key with overwhelming probability. This directly violates the claimed IND-CCA security of all four instances.

The comparison result must be normalized to a Boolean and expanded to exactly `0x00` or `0xff` before key selection.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C kem-18
tools/ngcc_attack kem-reject-mask kem-18/lib/libLoong128.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## kem-18-2: Reducible rings project LoongKEM into much smaller SLWE instances

Severity: High
Status: Lead
Layer: Design
Affected: Loong128, Loong384, and Loong512; Loong256's `X^16+1` is integer-irreducible
Discovery: Moderate
Exploitation: Projected-secret recovery is estimated at 2^73.06, 2^103.34, and 2^203.74 operations; full key recovery remains estimator-only
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-09-28
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/JHXFAJR6JLACWVD5ZIWPNP3H7N5OJOGG/)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §1](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

The specified rings split over the integers:

```text
X^12+1 = (X^4+1)(X^8-X^4+1)
X^20+1 = (X^4+1)(X^16-X^12+X^8-X^4+1)
X^24+1 = (X^8+1)(X^16-X^8+1).
```

The respective resultants are 81, 625, and 6561, all units modulo `q=8191`, so the two factors are also coprime over the scheme's field. The first public-key block row is entirely over this ring. Reducing it modulo either factor is therefore a public ring homomorphism that preserves shortness, while solving both quotient instances reconstructs the full PKE secret by CRT.

Using the exact alternating-fold secret distribution and a variance-matched model for the folded error and public-key rounding, the current MATZOV BDD estimator gives 73.06, 103.34, and 203.74 bits for the smaller components. These are far below Table 4's 147-, 398-, and 521-bit estimates, whose §5.3 analysis explicitly ignores the algebraic structure. Applying the same marginal model to the complementary components gives full-recovery estimates of 128.59, 365.51, and 399.31 bits; the latter two are below the named 384- and 512-bit targets.

This remains a Lead because coordinates in each complementary quotient have known correlations of magnitude `1/2`, while the standard estimator treats their marginals as independent. The exact decomposition, CRT reconstruction, covariance, and quoted estimator outputs are reproduced, but no covariance-aware full-size key recovery has yet validated the decisive complementary-component step. Under the classification policy, that missing step keeps this candidate-specific recovery path at High rather than Critical.

### Reproducing

Install Martin Albrecht's [lattice-estimator](https://github.com/malb/lattice-estimator) at audited commit `53da5982597709ba0fdf94ea37a84d822310fd84`, then run with a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kem-18/reproduce_reducible_ring.py
```

The script checks the integer factorizations, coprimality modulo 8191, quotient homomorphisms, CRT reconstruction, and exact covariance matrices before reproducing the six MATZOV BDD estimates. Its final `LIMITATION` line records the correlation not modeled by those estimates.

## kem-18-3: Public consistency equations recover Loong128, Loong256 and Loong384 shared secrets

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Loong128, Loong256 and Loong384; Loong512 was not evaluated
Discovery: Non-trivial
Exploitation: Practical 48-, 96- and 160-variable lattice recoveries followed by 2^12, 2^16 and 2^20 public re-encryptions
Credit: Tianyuan Xie, on behalf of the openHiTLS team, with GLM-5.3 assistance (corrected 2026-09-30)
Date: 2026-09-29
<!-- Credit correction: On 2026-09-30, the submitter clarified that “GPT-5.5” in the original submission email was a typo; the assistance was GLM-5.3. -->
Original source: [Xie's PKC Forum post and PoC](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VBOUFRS2CDGNLPEAR4ZBKZM4U5YHBTZY/)
Follow-up source: [Xie's LoongKEM256 GitHub issue #23](https://github.com/ngcc-dev/ngcc-harness/issues/23) and [Xie's Loong384 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3NE2MGXI6LLZEDV4R75OG7M4VGZNWBBL/)

LoongKEM publishes the structured matrix equation, naming the matrix `U0` in Algorithm 20; the reference implementation calls the corresponding buffer `U2`:

```text
U0 = Block(r1*A2) + R2*A4 + E4.
```

Negacyclic consistency eliminates the first term and gives 528 public equations in the 48 short coefficients of `r2`. A small Kannan-embedding/BKZ instance recovers one candidate. Subtracting `R2*B2` from the second ciphertext component leaves two plausible message patterns per negacyclic diagonal, or only `2^12 = 4096` messages. Public FO re-encryption identifies the unique message and derives the encapsulated shared secret.

We independently generated a fresh submitted-API key and ciphertext, then gave the attack only the 1,472-byte public key and 1,512-byte ciphertext. It recovered one `r2` candidate and the secret `6ece998be1b9b297d88833700a1c5221`; a separate encapsulation/decapsulation control outside the attack input produced the identical value. A second fresh transcript also reached a unique FO match. This is a public-only recovery of an honest session key and directly violates Loong128's IND-CCA claim, hence Critical.

For Loong256, `N=16` and `k2=6`, so the same public cancellation gives 1,440 equations in 96 short coefficients. Selecting 240 equations produces a 337-dimensional Kannan embedding. Progressive BKZ-20/30/40 recovers `r2`; the 16 negacyclic diagonals then leave `2^16=65,536` message candidates for public FO re-encryption. The attack code and transcript are pinned at commit [`0366a8a`](https://github.com/ifeelok92/ngcc-analysis/tree/0366a8aaf2914d08a5bb8e672e68a87e40a8ef15/instances/loong256).

Our independent replay recovered the posted transcript's shared secret after
130 public re-encryptions. A second run generated a fresh submitted-library
transcript, removed the `SS` line before the attack, and recovered the held-out
secret after 4,389 candidates. Ten further runs—five independent BKZ seeds and
five shuffled public-equation subsets—each found one `r2` candidate, generated
65,536 messages, and recovered the same posted secret. Their lattice phases
took 2,746–3,089 seconds per core under a 12-way parallel load.

For Loong384, `N=20` and `k2=8`: the same cancellation gives 3,040 equations in the 160 coefficients of `r2`, and a direct embedding is too large. Xie's 2026-11-14 post first projects through `X^20+1 = (X^4+1)·Φ40(X)` to 32 unknowns, recovered with a 93-dimensional BKZ-20 embedding. It then lifts back to 128 unknowns, solves a 281-dimensional weighted embedding with progressive BKZ-55 and beam decoding, and resolves `2^20` message candidates by public FO re-encryption. The code and transcript are pinned at commit [`a7d0c25`](https://github.com/ifeelok92/ngcc-analysis/tree/a7d0c25b6f36b003281aa82150cb8f5eb15f3569/instances/loong384). The repository omits the projection, lift and reduction drivers, so our replay reimplemented them from public data.

The posted instance is the archived reference transcript for seed byte `0x43`. Our replay recovered its secret. On a fresh archived-code transcript whose secret was withheld, the pipeline recovered `r2` after progressive BKZ to 55 and four BKZ-55 tours, about 10 minutes on one core. One of the `2^20` candidates, found in 18 minutes on 16 workers, re-encrypted to the ciphertext and gave the held-out secret.

### Reproducing

The forum attachment `poc2.zip` has SHA-256 `a358cef75d5ad1b801300fad4a70ab24dfc513ec9bacb2cb8c0e467e3d6ae951`. With Python `fpylll` installed, download and verify it, unpack it, then build its public-input helper against the archived Loong128 source:

```sh
curl -fLO 'https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VBOUFRS2CDGNLPEAR4ZBKZM4U5YHBTZY/attachment/4/poc2.zip'
printf '%s  %s\n' a358cef75d5ad1b801300fad4a70ab24dfc513ec9bacb2cb8c0e467e3d6ae951 poc2.zip | sha256sum -c -
unzip -q poc2.zip
gcc -O2 -Ikem-18/Implementations/Reference_Implementation/Loong128 \
  -o /tmp/dump_loong128_pkct poc2/dump_loong128_pkct.c \
  kem-18/Implementations/Reference_Implementation/Loong128/{KEM_Loong.c,poly.c,auxfunc.c,drng.c}
/tmp/dump_loong128_pkct 66 > /tmp/loong128-pkct.txt
python3 poc2/attack_public_only.py /tmp/loong128-pkct.txt --m 90 --block 40
```

The input file contains exactly `PK` and `CT` lines. The PoC refuses `SK` or expected-`SS` lines and derives the printed shared secret from its recovered message and public key.

For a fresh Loong256 transcript generated from the archived implementation, run:

```sh
PYTHON=/path/to/python-with-fpylll sh kem-18/reproduce_loong256.sh
```

The wrapper keeps the genuine shared secret outside the attack input, runs the
pinned public-data recovery, and compares the recovered value only after the
attack has finished. It applies a compatibility-only float conversion to the
PoC's post-BKZ RMS diagnostic on Sage builds where `fpylll` returns Sage
integers; candidate recovery is unchanged. Our fully loaded runs took about
46–52 minutes per core.

There is no Loong384 wrapper yet. The pinned commit lacks the projection, lift and reduction drivers that a public-data rerun needs. Its `verify_candidate.py` and frozen artifacts check only the posted instance.

## kem-18-4: The rejection key hashes the re-encryption instead of the received ciphertext

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: All four parameter sets, reference, optimized and additional implementations
Discovery: Moderate
Exploitation: Complete decryption secret recovered on all four parameter sets from decapsulation queries alone; each recovery matches the secret parsed from sk, and an equivalent decapsulation key rebuilt from the public key and the recovered secret returns the library's own shared secret for a fresh honest ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

Algorithm 24 (p. 21), line 4, sets the implicit-rejection key to `K̄ = H(salt‖c)` over the received ciphertext `c`. The code instead re-encrypts the decrypted message into `salt_ct+SEED_BYTES` (`KEM_Loong.c:289`) and hashes `salt‖c′` over that re-encryption (`:295`); the received `ct` is never hashed. These line numbers hold for all four sets, and the `kem_dec` function is identical in the reference, optimized and additional trees; the runtime test uses the reference build.

Every invalid ciphertext that decrypts to a given message `M′` therefore receives the same rejection output `H(salt‖Enc(pk, M′, γ′))`. The decapsulation oracle consequently answers whether two submitted ciphertexts decrypt to the same message, which is a plaintext-checking oracle on the static secret key. Plaintext-checking oracles are the standard starting point for key recovery against LWE-type KEMs, and the Fujisaki–Okamoto argument behind the claimed IND-CCA2 security (pp. 23, 26–27) does not cover this rejection rule.

The test flips bit 0 of one ciphertext byte. The decapsulator ORs the byte differences between `ct` and `c′` and negates the result as its selection mask (`:297–304`). When the flipped ciphertext still decrypts to the challenge message, `c′ = c*`, the OR is exactly `0x01` and its negation is `0xff`. The output is then the whole rejection key, not a bitwise mixture of it with the challenge key. This isolates the rejection-key binding from the mask construction. A fully normalized mask would still return the same `H(salt‖c*)` for every such ciphertext.

On the four prebuilt libraries, 12 to 16 of 16 single bit-0 flips of a challenge ciphertext returned one identical value, which was not the challenge key. Recomputing the hash with the code's SM3 XOF shows that this value is `H(salt‖c*)`, and none of the 16 outputs equals the specified `H(salt‖c_j)`. The remaining flips change the decrypted message and are rejected with other values. The mauled challenge does not return `K*`. The defect therefore gives an oracle whose target is the static secret key.

Reclassified from Medium to Critical on 2026-10-18 after full decryption-secret recovery. The coefficient-boundary method is adapted from earlier ML-KEM plaintext-checking-oracle key-recovery experiments. LoongKEM stores the secret directly in the coefficient domain (`decode_noise_vector`, `KEM_Loong.c`), and the message is an `N×N` matrix, so sweeping one compressed `V` coefficient moves exactly one message bit and turns the whole-message oracle into a per-bit boundary oracle. Perturbing one compressed `u` coefficient shifts the first secret block `s1` (`K1` degree-`N` polynomials) read from the first matrix row; perturbing one compressed `U` coefficient shifts the second block `s2` (`K2` polynomials, through the block negacyclic matrix `S2`) read from the same row. The `V`-compression boundary measured before and after bounded `±` perturbations pins each small secret coefficient exactly. The attack queries only the prebuilt `lib/*.so` through the uniform ABI and parses `sk` only for the final check. It recovered the complete secret of Loong128 (624 coefficients), Loong256 (1120), Loong384 (1600) and Loong512 (2160); each recovery matches the secret parsed from `sk` coefficient for coefficient. An equivalent decapsulation key is then built without copying any byte of the original: the recovered secret, the public key, `SM3(pk)` and an all-zero fallback salt. It decapsulates a fresh honest ciphertext to the library's own shared secret, and the same construction with one deliberately wrong coefficient does not. Because the fallback salt is arbitrary, the rebuilt key differs from the original only in its rejection outputs. Query counts and run times are given under Reproducing below.

The frozen implementation's oracle arises from the combination of two defects: the rejection key is bound to the re-encryption of the decrypted message rather than to the received ciphertext (this finding), and the selection mask is the bitwise negation of a nonzero difference byte rather than a normalised all-ones mask. The reproducer's predicate — `output == K* ⊕ (mask & (C0 ⊕ K*))`, with `mask` computed from the attacker-known `ct ⊕ c*` and `C0 = H(salt‖c*)` read once — holds because both are present. Arguing from the source alone, either defect alone is already sufficient for a plaintext-checking oracle on the static key. With a correct all-ones mask but this rejection rule, every invalid ciphertext returns `H(salt‖Enc(pk, M′, γ′))`, a value that depends only on the decrypted `M′`; it equals the fixed constant `H(salt‖c*)` for the ciphertexts that decrypt to the base message, and otherwise only by a negligible accidental collision, which is the oracle. With a correct `H(salt‖ct)` rejection rule but this partial mask, the mask leaves some byte positions holding `k_gamma = H(M′‖H(pk))` unmasked; those positions equal the known `K*` when `M′` is the base message, and otherwise only by a negligible accidental match, which is again the oracle. Eliminating the demonstrated oracle therefore requires fixing both.

Hashing the received ciphertext, `H(salt‖ct)`, as Algorithm 24 specifies, fixes this defect. Eliminating the demonstrated oracle also requires expanding the comparison result to a Boolean `0x00`/`0xff` selection mask.

### Reproducing

```sh
python3 kem-18/reproduce_rejection_reencryption.py
sh kem-18/reproduce_pco_key_recovery.sh            # full key recovery; NGCC_LONG=1 for all four sets
```

The first script shows the rejection-key collision directly: it uses the prebuilt `kem-18/lib/*.so` through ctypes, checks that honest decapsulation returns `K*` and that 16 bit-0 flips of `c*` give at least four identical outputs different from `K*`, and, when `hashlib` provides SM3, confirms the value is `H(salt‖c*)`. It runs in about two seconds.

The second script performs the full key recovery. It builds a small C attack (`kem-18/pco_loong.c`) in a temporary directory and queries only the prebuilt library through the uniform ABI loaded with `dlopen`; it never links the submission's internal decrypt. It prints, per set, that honest decapsulation matches, the recovered-versus-true coefficient count, the rebuilt-key re-decapsulation check, and the rejected-wrong-coefficient control, with the setup and recovery-batch query counts and wall time. The setup is the honest check plus about 80–90 decapsulations of bit-flipped ciphertexts that identify `C0`; it is reported separately from the recovery batch. By default it recovers the smallest set (Loong128), reported both for a single-process sequential run and for a fork-parallel run; `NGCC_LONG=1` recovers all four sets. The batch queries are independent, so the parallel run uses `fork()` workers (the decapsulator reads no mutable global state). With 24 workers, the recovery batch took 7.5 s (60,512 queries) for Loong128, 53 s (224,400) for Loong256, 231 s (320,500) for Loong384 and 322 s (276,864) for Loong512; the sequential Loong128 run took 135 s.

## kem-18-5: Public-key consistency equations recover the `s2` secret block

Severity: Medium
Status: Confirmed
Layer: Design
Affected: Loong128 and Loong256; Loong384 and Loong512 not recovered
Discovery: Moderate
Exploitation: Public-key-only recovery of the 48- and 96-coefficient `s2` blocks; no below-target full-key attack demonstrated
Credit: Gao Shixuan and Wang Zhinan, with Deepseek-V4.1-flash assistance
Date: 2026-11-11
Original source: [Gao and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/OSTKQAPQQLHIQ6KE4YR5DRHNVNOV3GX5/)

Algorithm 19 (p. 16) publishes

```text
B2 = PolysToBlockMat(A3*s1) + A4*S2 + E2,
```

compressed to `d_b` bits. Each `N×N` block of the first term is negacyclic, so subtracting the sign-adjusted, shifted first row of a block from each of its other rows cancels that term. Because `S2` is also negacyclic, the remaining terms are linear in the `k2·N` coefficients of `s2`, with coefficients from `A4` and hence from the public seed. This gives `k2·N(N−1)` equations: 528 for Loong128 and 1,440 for Loong256. Their errors are differences of two `E2` entries and two decompression errors, bounded by `2η + 2^(13−d_b)` (18 and 16).

Our independent implementation reads only a fresh public key from the submitted library. For Loong128, 90 equations in a 139-dimensional Kannan embedding returned one candidate in about 7 s on each of two keys. For Loong256, 240 equations (dimension 337) and progressive BKZ up to block size 40 returned one candidate in about 400 s. Each candidate equalled the `s2` parsed from `sk` afterwards. One Loong384 attempt, with 320 equations and BKZ-40, returned no candidate. The method is unresolved for Loong384 and Loong512.

`s2` is 48 of Loong128's 624 secret coefficients and 96 of Loong256's 1,120. Knowing it leaves `b1 − A2·s2 = A1·s1 + e1`. A plain-LWE model using only `b1` and the public-key rounding estimates this particular remaining-`s1` attack at 2^161.1 and 2^278.0 under the lattice-estimator's MATZOV model. Because the model ignores the remaining `B2` equations, these figures are not lower bounds on full-key recovery. This is a practical recovery of a long-term secret block without a demonstrated below-target full-key attack, hence Medium.

### Reproducing

With Python `numpy` and `fpylll`, and SM3 in `hashlib`:

```sh
python3 kem-18/reproduce_public_key_s2.py              # Loong128, two fresh keys
NGCC_LONG=1 python3 kem-18/reproduce_public_key_s2.py  # adds Loong256
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kem-18/reproduce_public_key_s2_estimate.py
```

The first script generates each key pair with the prebuilt `kem-18/lib` library. It parses `pk` as the C code does, builds the public equations, runs the lattice reduction, and only then compares the unique candidate with the `s2` stored in `sk`. The estimate uses lattice-estimator commit `53da5982597709ba0fdf94ea37a84d822310fd84`; its model ignores the remaining `B2` equations, so its figures are not lower bounds.

## kem-18-6: Modular reductions branch on secret-dependent values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Loong128, Loong256, Loong384 and Loong512; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: Local branch trace of the sign and zero pattern of decryption intermediates before the re-encryption check; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15

Every coefficient reduction goes through `standard_mod`, which ends with `if (x < 0 && res != 0) res = Q - res;`, and `central_mod`, which tests `if (res > 4095)` (`poly.c:39–50,67–75`). Decryption applies them to the products of the ciphertext with the secret key: `mat_mul(U1, S2, …)`, the inner product with `s`, and `vector_central_modulo_q` on the result (`KEM_Loong.c:205–214`; `poly.c:258,289,440`). These run on attacker-chosen ciphertexts before the validity decision.

GCC 15.2 at `-O2` and `-O3` keeps the conditional jumps (`jns`, `je`) attributed to `poly.c:45–47` at every inlined call site. A branch-trace observer therefore sees, per coefficient, whether a secret-dependent intermediate is negative or zero. No oracle or recovery was built.

Constant-time fix (easy, hence Low): reduce with masks, as the samplers and message decoder in the same file already do.

### Reproducing

```sh
d=kem-18/Implementations/Reference_Implementation/Loong128
gcc -O2 -g -w -I"$d" -c "$d/poly.c" -o /tmp/loong_poly.o
objdump -dl --no-show-raw-insn /tmp/loong_poly.o |
  awk '/^\/.*:[0-9]+/{loc=$1} /\tj[a-z]+ /{if ($2!="jmp") print loc, $2}' |
  grep -E 'poly.c:4[57]( |$)' | sort | uniq -c
```

The listing shows the conditional jumps of `standard_mod`. No timing was measured.

## kem-18-7: The failure analysis understates the compression errors, so Loong128 and Loong256 fail at about 2^-92 and 2^-84

Severity: High
Status: Proof gap
Layer: Design
Affected: Loong128 and Loong256 as specified in Table 2 and in the reference, optimized and additional trees (identical `params.h`); Loong384 meets its stated rate as the key average that Table 2 states, and Loong512 is at 2^-212 against a stated 2^-260
Discovery: Moderate
Exploitation: None demonstrated; 2^-11.8 (Loong128) and 2^-4.4 (Loong256) failures are expected among 2^80 honest decapsulations, ciphertext selection is estimated to reach a first failure within 2^80 queries at a cost far below the classical target, and no failure-based key recovery is shown
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 1

The paragraph "Probability of Decryption Failure" of §2.2.3 (physical pp. 19–20) writes each noise entry as `⟨r,e1⟩ + ⟨r,e2⟩ − ⟨e3,s⟩ − ⟨e4,s⟩ + e5 + e6` and gives all six vectors the variance η/2. Here `e2` and `e4` are the compression errors of the public key and of the ciphertext parts. Compress and Decompress (physical p. 7; `poly.c:474–485`) leave an error uniform on 2^(13−d) values. With three bits dropped (`db = du = 10` at Loong128 and Loong256), its second moment is 5.5, against η/2 = 2.5 and 2.0. With a product standard deviation of η/2, the specification's closed formula reproduces Table 2 (physical p. 21): 2^-142.5, 2^-161.6, 2^-190.3 and 2^-261.0.

With the compression-error law of the code, the exact law of one entry fails with probability 2^-99.0 at Loong128 and 2^-92.4 at Loong256. This computation treats the terms as independent, as the specification does. Over the N² entries the rates are 2^-91.8 and 2^-84.4. The same convolution with ψ_η in place of the compression errors gives 2^-142.5 and 2^-158.6, so the gap comes from this one modelling step. Instrumented reference decryption over 432,000 and 537,600 coefficients has noise standard deviations of 216.4 and 183.1. The exact model predicts 216.3 and 183.3, and the specification's model 193.5 and 133.9.

Theorem 2 (physical p. 26) carries a `q_H·δ` term. Honest failures stay just out of reach of 2^80 decapsulations. The encapsulator, however, knows `r`, `e3`, `e5` and `e6`, as well as the +1/2 mean of the public-key compression error. Rough Gaussian-conditional models estimate that selecting ciphertexts on these terms reaches a first failure within 2^80 queries. They put the cost at about 2^85–2^96 encapsulations at Loong256 and 2^95–2^98 at Loong128. No selection was run, and recovering the key from failures has not been costed.

Fix: Recompute δ with the second moments of the compression errors and retune η, `db`, `du` or q.

### Reproducing

```sh
python3 kem-18/reproduce_failure_rate.py
```

The script needs NumPy. It reads `params.h` from the three trees and checks the compression lines. It then evaluates the specification formula, the exact law with ψ_η errors as a control (which must stay near Table 2), and the exact law with the code's errors. The convolution is truncated, which only drops mass, so the per-entry tails are lower bounds. It takes about 3 seconds; `NGCC_LONG=1` adds Loong384 and Loong512.

## kem-18-8: Additional Loong384 and Loong512 encapsulation reads one byte past the public key

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Additional implementation, Loong384 and Loong512; the reference and optimized trees and additional Loong128 and Loong256 are not affected
Discovery: Trivial
Exploitation: Every encapsulation reads one byte past an exactly sized public key and faults when the key ends at a page boundary; no disclosure or output change shown
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #53](https://github.com/ngcc-dev/ngcc-harness/issues/53)

`decode_11bit_lsb` reads each 11-byte group with an 8-byte load at `src` and a 4-byte load at `src + 8` (`Additional_Implementation/Loong384/poly.c:676–677`; Loong512 `:811–812`). The packed matrix B is the last field of the public key (`KEM_Loong.c:127`). For its last group, the 4-byte load therefore covers one byte past the key: `pk[6444]` at Loong384 and `pk[10640]` at Loong512. That byte reaches only bits that `& 0x7FF` discards, so decoding is unaffected. Decapsulation re-encrypts with the public-key copy inside the secret key, which other fields follow.

With the makefile flags (`-O3 -march=native -fomit-frame-pointer`), encapsulation to an honest key that ends at an inaccessible page dies with SIGSEGV at both sets. With one byte of slack it succeeds, and the reference trees succeed in both placements. GCC AddressSanitizer reports a 4-byte heap read 0 bytes after an exactly sized 6444-byte Loong384 key. It does not flag Loong512, whose 10640-byte key ends on an 8-byte granule.

Fix: Assemble the last three bytes of each group byte by byte, as `encode_11bit_lsb` does (`:663–669`).

### Reproducing

```sh
sh kem-18/reproduce_additional_pk_overread.sh
```

For Loong384 and Loong512 the script checks the cited lines and builds the additional and reference trees with the makefile flags. It runs encapsulation with the key ending at an inaccessible page, both exactly and with one byte of slack. It then requires the AddressSanitizer report at Loong384. It takes about 12 seconds.

## kem-18-9: The KEM API ignores declared input lengths and over-reads short buffers

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Loong128, Loong256, Loong384 and Loong512 reference, optimized and additional implementations
Discovery: Trivial
Exploitation: Out-of-bounds read from a caller-supplied short public key, secret key or ciphertext; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GYNITFNAFPPGHTK757HYSDY5GLRZD2YN/)

`kem_enc` and `kem_dec` never use `pk_len_bytes`, `sk_len_bytes` or `ct_len_bytes` (`KEM_Loong.c:239–310`; the wrapper is the same in all twelve trees). Encapsulation hashes `PUBLICKEY_BYTES` bytes of the public key (`:250`) and decodes its matrix (`:126–127`). Decapsulation decodes the full ciphertext in `indcpa_decrypt` (`:277`, decoding at `:197–199`), reads the stored hash and rejection seed from the secret key (`:280`, `:286`) and compares `CIPHERTEXT_BYTES` bytes with the re-encryption (`:298–299`).

Under AddressSanitizer, an honest ciphertext copied into a heap buffer of exactly 16 bytes, or one byte short, and passed with that length gave a heap-buffer-overflow read during decapsulation, in `deserialize_lsb` (`poly.c:541`) in the reference trees and in the `decode_*bit_lsb` routines in the optimized trees. A public key one byte short gave one in the SM3 hash during encapsulation (called from `KEM_Loong.c:250`), and a secret key one byte short one at `KEM_Loong.c:286`. All twelve builds behaved this way. Full-length inputs ran cleanly and decapsulated to the encapsulated key. Callers that pass complete inputs are unaffected.

Fix: Return an error when a declared length differs from the parameter set's size.

### Reproducing

```sh
sh kem-18/reproduce_short_inputs.sh
```

The script checks all twelve wrappers in source and builds each tree with AddressSanitizer outside the source tree, with full-length inputs as the controls. In the additional trees, `poly.c` is built uninstrumented with the makefile's flags, so that a separate one-byte read past a full-length Loong384 or Loong512 public key does not stop the controls; the short-buffer reads are then caught in the wrapper and hash code. It takes about 20 seconds.

## kem-18-10: A failed XOF allocation leaves the previous session key in encapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Loong128, Loong256, Loong384 and Loong512 reference, optimized and additional implementations
Discovery: Moderate
Exploitation: If one XOF allocation fails, encapsulation returns success with the previous call's shared secret, which an earlier recipient already holds; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; stale-key consequence and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-07
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GYNITFNAFPPGHTK757HYSDY5GLRZD2YN/)

`kem_enc` keeps the shared secret and the encryption coins in an uninitialised stack array `k_gamma` (`KEM_Loong.c:246`). It fills the array with the contest's `pseudoXOF` (`:251`) and stores the status without checking it. When the helper's first allocation fails (`auxfunc.c:486–490`), it returns without writing its output. Encapsulation then copies the first `SHARED_KEY_BYTES` of `k_gamma` into the shared secret (`:253–255`), encrypts with the rest as coins (`:257`), and returns 0. None of the fifteen `pseudoXOF`, `sm3hash` and `get_random_number` statuses in the file is checked (`:64–82`, `:122–163`, `:232–233`, `:248–251`, `:283`, `:295`).

In the witness, one process encapsulates to Mallory, then to Bob with that allocation failing. In all twelve trees, GCC builds with the makefile flags reuse the previous call's `k_gamma`: the key returned for Bob equals the key Mallory decapsulated, and Bob's decapsulation does not agree. Mallory's key does not match without the failure, or when the stack is overwritten between the two calls. The reused value depends on the call sequence and the stack layout. In Loong128 builds, the same failure in key generation (`:76`) gave different secrets for different secret seeds under a fixed public seed, so no publicly computable key pair was shown.

The failing allocation is a fixed-size buffer inside the contest helper. KEM input sizes are fixed, so a caller cannot choose it, and no remote way to force the failure is shown; memory pressure or a resource limit is needed. Only the recipient of the previous encapsulation holds the reused key, hence Low.

Fix: Check every helper status, and on failure clear the outputs and return an error.

### Reproducing

```sh
sh kem-18/reproduce_stale_encaps_key.sh
```

The witness wraps `malloc` to fail the (`MSG_BYTES` + `HASH_BYTES` + 4)-byte allocation of `pseudoXOF` in the second encapsulation. It requires Mallory to predict the Alice–Bob key in that run only. It takes about 10 seconds.

## kem-18-11: `sample_vector` decodes 16-bit XOF words big-endian instead of Algorithm 7's little-endian order

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Loong128, Loong256, Loong384 and Loong512; reference, optimized and additional (AVX2) implementations (all twelve trees share the same `sample_vector` decoding expression)
Discovery: Trivial
Exploitation: None demonstrated; an implementation following Algorithm 7 produces a different public matrix `A`, fails KEM cross-interoperability (0/10 in both directions) with the submitted code, and does not reproduce the submitted KATs, while the sampled distribution over `Z_8191` remains strictly uniform
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance (first noted qualitatively as Discrepancy 2 in `kem-18/pseudocode.md`, 2026-09-21; 0/10 end-to-end KEM cross-interoperability experiment added during audit verification); independently reported across all twelve trees with exhaustive 65,536-pair verification by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #480](https://github.com/ngcc-dev/ngcc-harness/issues/480)

Algorithm 7 (`SampleVec`, `kem-18-spec.pdf`, PDF/printed p. 11, line 3) decodes each two-byte XOF chunk in little-endian order, `x ← bytes[i] + 2^8 · bytes[i + 1]`, accepting `x < 65528` (`8·q`) and reducing modulo `q = 8191`. In all twelve submitted trees (`{Reference,Optimized,Additional}_Implementation/Loong{128,256,384,512}`), `sample_vector` writes `uint16_t x = ((uint16_t)  (buf[i + 1]|buf[i] << 8));` directly beneath a comment stating `(little-endian)` (`poly.c:120` in the reference and additional trees, `:119` in the optimized trees). Because `<<` binds tighter than `|`, `buf[i]` is shifted into the high byte and decoded big-endian instead — an exact twin of `kem-09-9`.

Over uniform XOF bytes, swapping the two bytes of each pair is a bijection on `{0, …, 65535}`. In live builds at the makefile flags (`-O3 -march=native -fomit-frame-pointer`) across all twelve unmodified trees, exhaustive evaluation over all 65,536 byte pairs confirmed: asymmetric inputs such as `{0x01, 0x02}` return the big-endian value `258` rather than Algorithm 7's `513` (while symmetric controls such as `{0x12, 0x12}` agree on `4626`); `65,280/65,536` pairs (every asymmetric pair, exact because `q = 8191` is prime and `gcd(255, 8191) = 1`) diverge from Algorithm 7 little-endian; `0/65,536` diverge from big-endian; `7` pairs are rejected by little-endian yet accepted by big-endian and `7` vice versa (`{0xFF, 0xFF}` is rejected by both); and `65,528` pairs are accepted, hitting every residue in `[0, 8190]` exactly `8` times.

In end-to-end KEM interoperability tests added during audit verification across Loong128, Loong256, Loong384 and Loong512 (10 seeds each), unmodified Reference, Optimized and Additional implementations agreed `10/10` on `pk`, `ct` and decapsulated `ss`, and an Algorithm 7 little-endian patched reference peer was `10/10` self-consistent, whereas unmodified builds and the little-endian peer disagreed on `10/10` public keys and ciphertexts and achieved `0/10` cross-interoperability in both directions. This defect is independent of `kem-18-12`: it affects `poly.c` across all four matrix blocks `A1..A4`, whereas `kem-18-12` affects how `KEM_Loong.c` slices `A2..A4`; fixing either alone still leaves `0/10` specification interoperability.

Fix: Change `buf[i + 1]|buf[i] << 8` to `(uint16_t)buf[i] | ((uint16_t)buf[i + 1] << 8)` in `sample_vector` (`poly.c` across all twelve trees), or update Algorithm 7 if the submitted KATs are normative. Changing the code invalidates existing KATs.

### Reproducing

```sh
sh kem-18/reproduce_sample_vector_endian.sh
```

The audit verification script checks `poly.c` across all twelve trees, runs the exhaustive 65,536-pair `sample_vector` test on all twelve builds at shipped flags (`-O3 -march=native -fomit-frame-pointer`), and runs the 10-seed end-to-end KEM cross-interoperability experiment across Loong128..512 against an Algorithm 7 little-endian patched peer alongside Reference/Optimized/Additional and self-consistency controls. It takes about 22 seconds.

## kem-18-12: Flat `sample_vector` call diverges from Algorithm 19/20 four-slice matrix sampling (and Reference `poly.c` loops to `4*len` on a `3*len` buffer)

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Primary four-slice divergence: Loong128, Loong256, Loong384 and Loong512 across all twelve reference, optimized and additional (AVX2) trees (`KEM_Loong.c:70–72,121–123`). Secondary `4*len` loop bound: reference implementation only, all four parameter sets (`poly.c:118`)
Discovery: Trivial
Exploitation: None demonstrated; an implementation following Algorithms 19 and 20 derives different `A2`, `A3` and `A4` blocks and fails KEM cross-interoperability (0/10 in both directions) with the submitted code while the distribution of `A` remains uniform; the secondary reference `4*len` loop causes an ASan heap-buffer-overflow read on direct rejection-heavy `sample_vector` calls but is practically unreachable via the public `kem_*` API under random XOF (requiring `> xlen/2` rejections at rate `2^-13`, probability ~`2^-177,062` to `2^-1,278,656`)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance (secondary reference `4*len` loop bound previously noted qualitatively as Discrepancy 3 in `kem-18/pseudocode.md`, 2026-09-21)
Date: 2026-12-28
Original source: [GitHub issue #481](https://github.com/ngcc-dev/ngcc-harness/issues/481)

Algorithms 19 (`kem-18-spec.pdf`, p. 16, lines 3–7) and 20 (p. 17, lines 2–6), using Algorithms 7–9 (pp. 11–12), expand `x ← XOF(ρ)` to `3·xlen = 3·(k1²N + 2k1k2N + k2²N²)` bytes and sample the four blocks `A1`, `A2`, `A3`, `A4` via four separate calls at 3-byte-per-element offsets: `x`, `x + 3k1²N`, `x + 3(k1²N + k1k2N)`, and `x + 3(k1²N + 2k1k2N)` (note a minor specification notation quirk: Algorithm 8 defines `SampleMat(bytes, k)` with two arguments whereas Algorithm 19 line 7 and Algorithm 20 line 6 write `SampleMat(..., k2N, k2N)` with three). In all twelve submitted trees (`{Reference,Optimized,Additional}_Implementation/Loong{128,256,384,512}`), `indcpa_keypair` (`KEM_Loong.c:70–72`) and `indcpa_encrypt` (`KEM_Loong.c:121–123`) instead allocate `uint8_t x[3*xlen]` and issue a single flat `sample_vector(x, A, xlen);` call.

At shipped makefile flags (`-O3 -march=native -fomit-frame-pointer`) across Loong128..512, direct block-level comparison confirms two effects: with zero rejections, flat sampling agrees identically (`0` diffs) with a packed `2*...`-offset four-slice control yet diverges from Algorithm 19/20's `3*...`-offset sampling across `A2`, `A3` and `A4` (`0` diffs in `A1`; ~`99.98%` of entries differ in `A2..A4`); once even a single rejection occurs in `A1` (analytic rate `96.58%`, `99.97%`, `99.9997%` and `99.999999%` across Loong128..512 at per-pair rejection rate `2^-13`), flat sampling shifts all subsequent block boundaries and diverges from packed `2*...` across `A2..A4` as well. In 10-seed end-to-end KEM tests across Loong128..512, unmodified Reference, Optimized and Additional implementations agree `10/10`, and an Algorithm 19/20 four-slice patched peer (retaining the same `poly.c` byte order to isolate this finding from `kem-18-11`) is `10/10` self-consistent, whereas unmodified builds and the four-slice peer disagree on `10/10` public keys and ciphertexts and fail cross-interoperability `0/10` in both directions. The sampled matrix `A` remains uniformly distributed over `Z_8191`.

A secondary defect affects only the four reference trees: `Reference_Implementation/Loong{128,256,384,512}/poly.c:118` loops `for (size_t i = 0; i < 4*len && count < len; i += 2)`, whereas Optimized (`poly.c:117`), Additional (`poly.c:118`), Algorithm 7 line 2 (`i < 3t`) and callers (`uint8_t x[3*xlen]`) all bound the input buffer at `3*len` bytes. Under AddressSanitizer on a direct `sample_vector(buf, out, 2)` call with a 6-byte (`3*len`) `0xFF`-filled heap buffer, all four reference trees abort with `heap-buffer-overflow` `READ of size 1` at `poly.c:120` (while a `0x00`-filled buffer exits cleanly and all eight optimized and additional trees exit `0` on `0xFF`). Through the public `kem_*` API under random XOF output, reaching byte `3*xlen` requires more than `xlen/2` rejections at rate `2^-13` (probability ~`2^-177,062` at Loong128 down to ~`2^-1,278,656` at Loong512), so the over-read is practically unreachable via the public API; the primary Low finding rests on the 100% public-API Algorithm 19/20 interoperability divergence.

Fix: Replace the single `sample_vector(x, A, xlen)` call in `indcpa_keypair` and `indcpa_encrypt` across all twelve `KEM_Loong.c` files with four `sample_vector` calls at Algorithm 19/20's `3*...` offsets (if specification conformance is desired; KAT outputs will change), and tighten the reference `poly.c:118` loop guard from `4*len` to `3*len` to match Optimized, Additional and Algorithm 7.

### Reproducing

```sh
sh kem-18/reproduce_sample_matrix_flat_slices.sh
```

The script verifies `KEM_Loong.c` and `poly.c` across all twelve trees, runs block-level 0-rejection and 1-rejection comparisons and 10-seed end-to-end KEM cross-interoperability tests across Loong128..512 at shipped flags against an Algorithm 19/20 four-slice peer (with Reference/Optimized/Additional and self-consistency controls), and runs the AddressSanitizer direct `sample_vector` check across all twelve trees (`4/4` Reference abort with `READ of size 1` at `poly.c:120`; `8/8` Optimized/Additional and `0x00` controls exit `0`). It takes about 21 seconds.
