<!-- synchronized report: hash-23/report.md -->
Candidate: QILIN
Family: Symmetric (sponge)
Archive: [QILIN.zip](https://www.niccs.org.cn/niccs/Proposal/Cryptographic%20Hash%20Algorithms/Round%201%20candidates/QILIN.zip) (SHA-256: `10335345f6a6cca5e4be688ef42230dff983049483acecbd43f38febb7618609`)

## hash-23-1: Unvalidated digest lengths overrun the final-block stack buffer

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All six reference and optimized `CryptHash` wrappers
Discovery: Trivial
Exploitation: A request for an unsupported digest length writes message bytes past a 265-byte stack buffer, or never returns in the reference; no control-flow hijack demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-11-11
Original source: [GitHub issue #38](https://github.com/ngcc-dev/ngcc-harness/issues/38)

`CryptHash` computes the sponge rate from the caller's `digest_len_bits`, `rate_bits = 3136 - 2*digest_len_bits` (reference `CryptHash_AlgorithmInstance.c:70`, optimized `:17`), and never checks it. The supported lengths of 512, 768 and 1024 bits give rates of at most 264 bytes, which fit the fixed `uint8_t last_block[265]` (`:97`, optimized `:53`). A smaller request gives a larger rate. For 256 bits the rate is 328 bytes, and the final message fragment is copied into `last_block` (`:103`, optimized `:59`). A full fragment gives a 328-byte `memcpy` into the 265-byte stack buffer, a 63-byte overflow of message bytes. The reference then absorbs `rate_words*8` bytes from the same object (`:131–135`), so out-of-bounds stack bytes also enter the returned digest. A request for 1568 bits gives a zero rate, and the reference absorption loop never advances. An unsupported length such as 1000 returns success, with 120 output bytes from the reference and none from the optimized tree.

The overflow is reached by an ordinary-looking request for a shorter digest, with attacker-supplied message bytes as the written data. The wrapper should reject every length other than the supported tiers before computing the rate.

### Reproducing

```sh
sh hash-23/reproduce_digest_length.sh
```

The script checks the unvalidated rate computation in all six wrappers. It then builds each unmodified wrapper with AddressSanitizer. As controls, 512-, 768- and 1024-bit requests with a 2623-bit message must run cleanly. A 256-bit request on the same message must give a `WRITE of size 328` in `CryptHash`. A 1568-bit request to each reference build must still be running after five seconds. It does not attempt to exploit the overwrite.

## hash-23-2: A rotation by zero shifts by 64 and gives wrong, colliding digests in Clang LTO builds

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: QILIN-512, -768 and -1024 reference implementation built by Clang 21.1.8 with link-time optimization and tuning for AMD Zen 3, 4 or 5; GCC 15 builds, Clang 21.1.8 builds without LTO or with other tuning, and the optimized implementation are not affected; other compiler versions were not tested
Discovery: Moderate
Exploitation: In affected builds most bytes of a message block do not influence the digest, so messages differing only in those bytes collide at no cost; the submitted Makefiles select GCC
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #41](https://github.com/ngcc-dev/ngcc-harness/issues/41), following [issue #28](https://github.com/ngcc-dev/ngcc-harness/issues/28)

`ROL64(a, offset)` computes `(a << offset) | (a >> (64 - offset))` (`Reference_Implementation/QILIN-*/CryptHash_AlgorithmInstance.h:30`). In the linear layer of `Qilinf`, 12 of the 28 rotation amounts in `m[28]` are zero (`CryptHash_AlgorithmInstance.c:25`). `ROL64(y[n2[j-7]][i], m[j-7])` (`:36`) therefore shifts a 64-bit value by 64, which is undefined in C. The permutation runs on every `CryptHash` call. The optimized implementation unrolls the layer with rotation amounts 1 to 54 only.

Clang 21.1.8 gives digests that differ from the KAT_2_12 vectors for all three instances when built with `-O2 -flto -mtune=znver4`, or with the ICCS guide's performance flags (`-O3 -march=x86-64 -mavx2 -flto …`) tuned for Zen 4. The all-zero one-block message and the same message with byte 8 set to `ff` collide. For QILIN-512, setting any one of 192 to 193 of the 264 rate bytes to `ff` leaves the digest unchanged; with the performance flags the count is 240. The corresponding counts are 144–145 and 168 of 200 for QILIN-768, and 96 and 104 of 136 for QILIN-1024. The `-O2` build's digests also vary between runs. Zen 3 and Zen 5 tuning behave the same way, and the reporters observed the failure with the guide's `-mtune=native` on a Zen 4 host. Generic, Zen 2 and Intel tuning, Clang without LTO, and GCC with the same flags all reproduce the vectors. Masking both shift counts with `& 63` restores the vectors and removes the collisions under the same flags.

Fix: mask both shift counts in `ROL64`, or special-case a zero rotation.

### Reproducing

```sh
sh hash-23/reproduce_rotate_zero.sh
```

The witness needs an x86-64 Clang that links with `-flto`, and skips otherwise. For each instance it generates a KAT_2_12 file with the submitted generator, compares it with `kat.sha256`, and tests the collision. GCC `-O2` and a masked-`ROL64` Clang build are the controls. It takes about 20 seconds.

## hash-23-3: Section 4.4.3 lacks a complete quantum proof for QILIN's stated preimage strengths and QILIN-1024's 2^341.3 collision claim

Severity: Medium
Status: Proof gap
Layer: Design
Affected: QILIN-512, QILIN-768, and QILIN-1024 quantum security analysis in hash-23-spec.pdf §4.4.3 (PDF p. 31)
Discovery: Moderate
Exploitation: Candidate-specific proof-coverage gap only; no new full-round attack is demonstrated by this filing. Section 4.4.3 cites [ACMT25] indifferentiability and full-r-bit collision/preimage bounds, but supplies no applicable reduction for its informal d < r output extension. Bhaumik's repaired Eq. (7)/(9) gives illustrative C = 1, ell = 1 displayed-term crossovers at 2^168.73, 2^254.06, and 2^181.33; these are not unconditional vacuity thresholds because the paper does not specify C >= 1. The separate optimistic 3/12-round QILIN-512 estimate in the specification is disclosed below and is not assessed by this filing
Credit: Ritam Bhaumik (arXiv:2612.43068v1, identifying the [ACMT25] indifferentiability comparison gap and Theorem 1 bound); QILIN §4.4.3 proof-coverage audit by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-29

Reference: [Ritam Bhaumik, *Quantum Indifferentiability of the Sponge and Duplex Constructions*, `arXiv:2612.43068v1` (December 2026)](https://arxiv.org/abs/2612.43068). Primary scope comparison: [Alagic et al., *The Sponge is Quantum Indifferentiable*, `arXiv:2504.16887` / ePrint 2025/731](https://arxiv.org/abs/2504.16887), Theorems 2.1–2.2.

In `hash-23-spec.pdf` §4.4.3 (PDF p. 31), QILIN fixes state width `b = 3136` bits (`c = 2d`, `r = 3136 − 2d` in Reference `CryptHash_AlgorithmInstance.c:70` and Optimized `:17`), giving `(r, c, min(r, c)) = (2112, 1024, 1024)`, `(1600, 1536, 1536)`, and `(1088, 2048, 1088)` for QILIN-512, QILIN-768, and QILIN-1024. Section 4.4.3 cites [ACMT25] for quantum indifferentiability and for single-squeeze collision/preimage bounds, adds an informal `d`-bit remark — *"According to our understanding of their method, the result will be `tilde-Omega(2^(min(min(r,c)/5, d/3)))` for the sponge with an output length of `d` (`d <= r`)"* — and then states quantum strengths `2^170.7`, `2^256`, `2^341.3` (collision) and `2^256`, `2^384`, `2^512` (preimage) from generic black-box BHT/Grover attack upper bounds.

1. **Indifferentiability: corrected bound, conditional numerical illustrations.** Bhaumik shows that [ACMT25]'s comparison step does not establish its indifferentiability claim and independently proves Theorem 1 (Eqs. 7 and 9, pp. 30–31):
   `Adv^(qindiff)_(Sp,1)(q, ℓ) <= min{1, C ℓ^6 q^3 δ_sp + C 2^-b}` with `δ_sp = sqrt(b 2^-c + 2^-r)`.
   The paper leaves `C` as an unspecified positive absolute constant and does not state `C >= 1`. For the normalized choice `C = 1, ℓ = 1`, the displayed-term crossovers are approximately **`2^168.73`**, **`2^254.06`**, and **`2^181.33`** queries for the three tiers. These are illustrative normalized calculations, not unconditional theorem-vacuity thresholds. If one additionally assumes `C >= 1`, monotonicity in `C` and `ℓ >= 1` makes them conditional upper ceilings for a non-vacuous (`< 1`) bound for every such `C` and nonempty input; Bhaumik does not state that extra assumption. Without it, the values are not unconditional vacuity thresholds or concrete certified security levels. Indifferentiability also needs a compatible reduction and query model; an advantage below 1 is not by itself a collision or preimage proof.
2. **Direct collision/preimage bounds: full-`r` scope versus the informal `d < r` extension.** Bhaumik explicitly notes (§1.3, printed p. 24; §7.5, printed p. 69) that [ACMT25, §VI]'s collision and preimage arguments do not use the flawed comparison and are not affected. The primary [ACMT25] Theorems 2.1–2.2 nevertheless state those bounds for full `r`-bit outputs (`y ∈ {0,1}^r`). Their full-`r` exponent scales are `2^204.80`, `2^307.20`, and `2^217.60`; they are not applicable numerical ceilings for QILIN's shorter `d`-bit outputs. Section 4.4.3 supplies no reduction for its informal `d < r` formula. That formula evaluates to `min(1088/5, 1024/3) = 217.60` on QILIN-1024, which is `123.7` below its stated `2^341.3` collision exponent. As a separate cross-tier numerical comparison, `217.60` is also `38.4` below QILIN-768's `2^256.00`; neither comparison is an attack or a proof that the stated claim is false.
3. **Generic attack upper bounds are not matching lower-bound certificates.** Generic BHT/Grover costs `O(2^(d/3))` and `O(2^(d/2))` upper-bound the work of particular black-box attacks. They do not prove the stated lower bounds in the quantum random-permutation model `(φ, φ^-1)`, and the full-`r` theorem does not supply the missing truncated-output reduction. The candidate-specific gap is therefore the absence of an applicable complete proof for the advertised `d`-bit claims, not a demonstrated full-round below-target attack.

**Scope note — separate reduced-round estimate.** The following subsection, **"Quantum collision attack on 3-round QILIN-512"** (`hash-23-spec.md:1405-1479`), separately presents an optimistic coherent-oracle estimate of `2^139.18` against generic `2^170.67` for **3/12 rounds** of QILIN-512 (the submitted full QILIN-512 instance uses 12 rounds), with reversible-oracle and quantum-readable-table assumptions at `:1407`. This filing does not validate or exclude that reduced-round estimate. Accordingly, any statement that no below-generic quantum attack has been demonstrated is limited to **full-round QILIN**; the reduced-round estimate and its assumptions require separate assessment.

Because §4.4.3 leaves candidate-specific theorem, truncation, and reduction steps incomplete, this entry is classified as `Medium / Proof gap / Design` under `REPORT_CLASSIFICATION.md:207-217,257-265,479-480`. No new full-round attack is demonstrated by this filing; the separate 3/12-round estimate is not assessed here.

Fix: Update Proposition 2 to cite Bhaumik's repaired theorem with its actual hypotheses and unspecified constant; supply an applicable `d < r` collision/preimage reduction or label the formula conjectural; distinguish generic attack targets from proved lower bounds; and assess the separate reduced-round (3/12-round) coherent-oracle estimate under its stated assumptions.

### Reproducing

```sh
python3 -B hash-23/reproduce_quantum_sponge_proof_gap.py
```

The standalone script checks `r = 3136 − 2 * digest_len_bits` across all six Reference and Optimized `CryptHash_AlgorithmInstance.c` files, checks the full-round counts, and checks the §4.4.3 wording and separate 3/12-round-estimate marker when local specification text is present. It evaluates Eq. (7) and the normalized `C = 1, ℓ = 1` Eq. (9) expression at both collision and preimage claim exponents, prints the illustrative displayed-term crossovers `2^168.73`, `2^254.06`, and `2^181.33` (with any `C >= 1` monotonic ceiling explicitly conditional), and evaluates the full-`r` Proposition 3 necessary-query scales and informal `d`-bit exponents. Intermediate calculations use `Decimal`; displayed logarithms are rounded floating-point values. The script does not determine the unspecified constant `C`, prove unconditional vacuity, establish truncated-output security, or validate the reduced-round estimate. It uses only the Python 3 standard library and runs in under 1 second.
