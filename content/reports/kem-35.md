<!-- synchronized report: kem-35/report.md -->
Candidate: Scloud+
Family: Lattice-based (unstructured LWE with Barnes–Wall decoding)
Archive: [Scloud+.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Scloud%2B.zip) (SHA-256: `050aad7293ec90fafd9070e82877eedc81caf0aaaca932c995619a3f35429876`)

## kem-35-1: Re-encryption rejection sampling leaks the decrypted-message class

Severity: High
Status: Confirmed
Layer: Side-channel
Affected: Reference and optimized Scloud+-256, -384, and -512; all AES, SHAKE, and SM3 families
Discovery: Moderate
Exploitation: Physical timing recovers 12,743 of 13,024 secret coefficients (97.8%) in 26.4 minutes; completion to an exact key is not demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/4CQU6FWGGX4KK7XBHMBM6535CHEYX7HF/) and [pinned public artifact](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/709d5ec64239206effb2667ca853ddcef3c060b4/scloudplus-reencryption-timing)
Follow-up source: [Scloud+ team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HB2HHFE5IOTHF43Z5ZBNDKT26KSNT3AD/)

Practical follow-up: [Weng et al.'s PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/PKC56RYJY3CKBY4NLXIWOZMU7LI3FV5V/) and [pinned recovery artifact](https://github.com/Yutianrun/scloudplus-timing-sca/tree/5fa4a879ba95d36b3bd1e4ff5ad553c7c9a64ef3)

Decapsulation re-encrypts the decrypted message `m'` for its Fujisaki--Okamoto check (`common/kem.c:96–113`). The resulting seed enters the BD6 or BD12 rejection sampler, whose number of accepted candidates, refills, and XOF squeezes depends on that secret-derived seed (`common/sample.c:325–374,401–446`). The accepted-bit compaction also writes through the secret-derived index `count` (`common/sample.c:345–364,421–436`; `avx2/sample_avx2.c:139,161,206–226`). Both the reference and AVX2 implementations therefore have a decrypted-message-dependent execution trace. Scloud+-128 and -192 use non-rejection samplers and are controls.

Instrumentation over 5,000 honest Scloud+-256 decapsulations measured 296--301 sampler batches and 53--54 XOF squeezes. The original post reports a 6,209-cycle sampler-only gap with Welch's `t = 53.2`; independent reruns measured significant but host-dependent gaps around 6,000--6,700 cycles. These are microbenchmarks of the sampler, not whole decapsulation: the post estimates only a 0.1--0.3% end-to-end effect.

The first post stopped at a plaintext-checking-style timing bit. The practical follow-up applies differential physical measurements to Scloud+-L256's AVX2/AES-NI implementation. With 400 baseline decapsulations per coefficient it recovers 12,743 of 13,024 coefficients (97.8%) in 325.2 seconds of offline search plus 1,260.2 seconds of physical recovery. The published run supplies neither confidence scores nor a second-pass method for the remaining 281 errors, and it does not demonstrate a working decapsulation key. High follows from the candidate-specific near-recovery path; it does not assume that completing the key is easy. The submission makes no constant-time claim, so the result is not Critical under the classification policy.

### Constant-time fix (moderate; Medium remediation floor)

Make candidate generation and compaction consume fixed work: process a fixed upper-bound number of candidates and select accepted values obliviously. This is a substantive sampler rewrite rather than a local mask, but it uses standard fixed-work and oblivious-compaction techniques; the expected cost is moderate and has not been measured here.

### Proposed fixes

The original post proposes processing a fixed upper-bound number of candidates with constant-time compaction, or replacing the rejection sampler with a non-rejection construction based on fixed-point comparison against `1/6` or `1/12`. The team confirms the message-dependent refills, XOF calls and compaction addresses, and proposes fixed candidate work with oblivious, order-preserving compaction and fixed-work handling of insufficient candidates. No revised implementation is reported; these proposals are recorded without evaluation.

### Reproducing

```sh
sh kem-35/reproduce_reencryption_timing.sh
```

The earlier wrapper fetches the pinned artifact and runs its deterministic squeeze-count and timing experiments against the archived optimized implementation. It requires network access, an x86-64 processor with AVX2 and AES-NI, and `taskset` from util-linux. Absolute cycle counts depend on host scheduling; the deterministic squeeze-count result does not.

To validate the later recovery evidence:

```sh
sh kem-35/reproduce_partial_key_recovery.sh
```

It fetches and hash-checks the pinned artifact and validates its recorded 12,743/13,024 recovery. Set `NGCC_SLOW=1` to rerun the roughly 26-minute AVX2/AES-NI experiment.

## kem-35-2: SM3-family hash failures give a fixed key pair or a public shared secret

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: SM3 family at all five levels: reference implementation (key generation, encapsulation, decapsulation) and AVX2 optimized implementation (encapsulation, decapsulation); AES and SHAKE families are not affected
Discovery: Moderate
Exploitation: If one fixed-size allocation fails, key generation returns a fixed key pair whose secret anyone can compute, or encapsulation or decapsulation returns a shared secret computable from the ciphertext or all zero; every call returns 0; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #80](https://github.com/ngcc-dev/ngcc-harness/issues/80)

The SM3 adapters `scloudplus_F`, `scloudplus_G`, `scloudplus_H` and `scloudplus_K` return `void` and zero their output when the SM3 pseudoXOF or pseudohash fails (`common/hash_sm3_portable.c:328–368`, `avx2/hash_sm3_avx2.c:367–407`). Key generation, encapsulation and decapsulation still return 0 (`common/pke.c:67–76`, `common/kem.c:73–79, 106–117`). Three failures matter:

- `F(alpha)` in key generation. Its only allocation is the helper's message buffer (`ref/sm3_reference.c:487`, 69–133 bytes). `seedA ‖ r1 ‖ r2` becomes zero, so every such call returns the same key pair.
- `G(m ‖ H(pk))` in encapsulation, again only the helper's buffer. The coins and key-confirmation value become zero, and the shared secret is `K(0^h ‖ ct)`.
- `K` in encapsulation or decapsulation. Its labelled input of `1 + h + |ct|` bytes (6,225–48,449) exceeds a 512-byte stack buffer, so the adapter allocates it (`common/hash_sm3_portable.c:66–72`, `avx2/hash_sm3_avx2.c:89–95`). On failure the shared secret is zero, in decapsulation for any ciphertext.

Byte-aligned AVX2 pseudoXOF calls allocate nothing (`avx2/sm3_avx2.c:1048–1080`), so only `K` applies there, as it does by source in the AArch64 SM3 build (not run). At every level, two faulted key generations from different seeds gave identical keys, and a third decapsulated an honest sender's key to them; the `G` and `K` faults gave the predicted keys. Unfaulted controls did neither.

All sizes are fixed by the parameter set. The `F` and `G` allocations are inside the contest helper (`ref/sm3_reference.c` copies `auxfunc.c`); the `K` allocation is Scloud+'s own but exposes only the failing call's key.

Fix: Propagate the status of F, G, H, K and the sampler's squeeze (`common/sample.c:97`) as errors; `K`'s fixed-size input needs no allocation.

### Reproducing

```sh
sh kem-35/reproduce_sm3_alloc_failure.sh
```

The witness checks the cited lines, builds the reference sets with the Makefile's sources and the AVX2 sets with the CMake flags, fails one allocation of a chosen size, and compares each call with an unfaulted control. It takes about 75 seconds.

## kem-35-3: Without the Gaussian and independence steps, Eq. (9) no longer certifies a 2^-512 failure rate for Scloud+-512

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Scloud+-512 specification (Section 3.1.4, Table 16)
Discovery: Moderate
Exploitation: The Eq. (9) ball-test failure probability is about 2^-510.6 per block with the exact noise law and shared row vectors, against 2^-552.6 in Table 16; about 2^-429.6 honest failures are expected in 2^80 decapsulations; no failure-based attack is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #198](https://github.com/ngcc-dev/ngcc-harness/issues/198)
Follow-up source: [Xu and Hu's 2026-12-30 UTC PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/CCRSWLXANAN7VKFFSQQK6H4J2QUEOHB4/)

Section 3.1.4 (physical pp. 19–20) counts a decryption as correct when every 128-coordinate block ε_j of E_total = S′E + E2 − E1S satisfies ‖ε_j‖² ≤ 131,072 for Scloud+-512 (Eq. 9). Eq. (10) then treats the coordinates as independent Gaussians ("Assuming independence of the components of E_total", p. 19) and gives 2^-552.6 (Table 16, p. 20); page 11 states that every set is below 2^-λ "with some margin". The code samples i.i.d. BD(1/12) entries (`sample.c:421–458`) and decodes rows 0–7 and 8–15 of the row-major 16 × 16 matrix D = C2 − C1S as the two blocks (`encode.c:456–502`, `pke.c:138–158`), so the 16 coordinates of a row share S′_i and E1_i.

Evaluated exactly, the block failure probability of Eq. (9) is 2^-519.4 with independent coordinates of the exact marginal law. If the coordinates of each row share W = hw(S′_i) + hw(E1_i) ~ Bin(4800, 22/144), with the columns still treated as fresh, it lies between 2^-510.57 and 2^-510.54, above 2^-512 for one block and 2^-509.6 for the two. Sharing within columns alone gives 2^-515.4. A Monte Carlo of the full noise over 8·10^6 blocks at shallow thresholds lies above the row model.

The ball test is only a sufficient condition and the decoder corrects many errors beyond it, so the actual failure rate is probably lower and has not been shown to exceed 2^-512; what fails is the submitted certificate. Scloud+-128 to -384 keep their margins in the independent exact model.

In a [PKC Forum post on 2026-12-30 UTC](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/CCRSWLXANAN7VKFFSQQK6H4J2QUEOHB4/) (`2026-12-30 07:38:01 UTC` / `2026-12-30T08:38:01+01:00`), Haomeng Xu and Lei Hu confirm that Table 16 does not establish the `2^-512` target for Scloud+-512 and outline a recursive polyhedral outer-half-space region strictly between the packing ball and the Barnes–Wall decoding region combined with inner-index product grouping (under an ideal independent Bernoulli-difference sampling model that does not quantify finite-seed SHAKE-256 or SM3 expansion), announcing full-message DFR upper bounds `< 2^-162`, `< 2^-271`, `< 2^-326`, `< 2^-551`, and `< 2^-598` across Scloud+-128..512 and forthcoming verification code and Lean 4 proofs. Because the paper, verification code, and Lean 4 proofs are not yet publicly released for evaluation and the archived Round-1 specification's Eq. (9)/(10) derivation remains defective, this entry stays `Medium / Proof gap / Design`.

Fix: Bound the failure rate without the independence step, by conditioning on the row and column weights or by bounding the decoder beyond the packing radius; if the ball test must certify 2^-512, reduce the noise or enlarge q/g and republish Table 16.

### Reproducing

```sh
sh kem-35/reproduce_dfr_ball.sh
NGCC_LONG=1 sh kem-35/reproduce_dfr_ball.sh
```

The witness checks the cited parameter, sampler and block lines, reproduces Table 16 from Eq. (10), and evaluates the independent exact model and a proven lower bound for the row model (2^-511.41 with squares binned by 8) in about 35 seconds on two jobs. `NGCC_LONG=1` computes the exact row and column brackets (about 40 minutes on two jobs).
