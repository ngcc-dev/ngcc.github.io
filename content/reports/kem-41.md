<!-- synchronized report: kem-41/report.md -->
Candidate: ZEN
Family: Lattice (NTRU)
Archive: [ZEN.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/ZEN.zip) (SHA-256: `69eba070320fc6cb365fb6d43d2b74460487732aeb7e607fac2d6c1b3a64a80e`)

## kem-41-1: The numerical DFR model averages over messages while the proof assumes worst-case correctness

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All ZEN parameter rows analyzed in Tables 2 and 3
Discovery: Moderate
Exploitation: Model lower bounds on the per-key worst-case failure probability exceed the averaged estimates, but no attack within 2^80 decapsulations is demonstrated
Credit: Leo Luo (archive sender `leoluo`)
Date: 2026-10-03
Original source: [Leo Luo's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LHS3HBDIJHUIDAKS5Q7H3FXGDY7CLNHZ/)
Follow-up source: [ZEN team's revised-version announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AZGO7YMBSBRJNAY55767GRFQW652UQNB/)

Theorem 2 in §5.2 writes the PKE correctness error as
`delta_ZEN = max_m Pr[Decrypt(sk, Encrypt(pk,m,rho)) != m]`, with the
probability over key generation and encryption coins. The HHK17 and QROM
Fujisaki--Okamoto theorems cited there require the stronger per-key quantity
`E_sk[max_m Pr_rho[failure]]`, with the maximum inside the expectation over
keys. Thus the specification's displayed definition does not match the cited
theorems. The numerical model in §5.3 is weaker still: it assigns the message
coefficients an independent uniform binary distribution and therefore
averages over messages. Tables 2 and 3 use that model for the stated DFRs and
failure-attack margins.

The original post chooses each message bit as a function of three secret-key
coefficients. Such a per-key choice is admissible under the inner maximum
required by the cited theorems. Its script reproduces the specification's
averaged values and obtains much larger failure-model values, with gaps from
16.88 to 124.42 bits across the six rows. Those values are therefore model
lower bounds on the per-key worst-case quantity the reduction needs, rather
than merely diagnostics. They range from about `2^-104.69` to `2^-214.41`, so
even the largest still requires more than `2^80` decapsulations for an
expected failure. The result establishes a Medium proof gap, not a demonstrated
decryption-failure attack within the evaluation budget or a revised security
level.

### Follow-up Analysis

The [ZEN team's response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7XCR7SE5QOJMFTS5WCNTKX7FA7M7P3TC/) agrees that the generic FO reduction's worst-case correctness notion and the concrete averaged failure behavior differ. It argues that locating a key-dependent bad message from the public key adds substantial work, and reports tighter classical/quantum failure-attack estimates above the three claimed levels even with a `2^80` online-query budget. Those new estimates were not independently reproduced here and do not repair the displayed theorem/model mismatch in the frozen submission, so the classification is unchanged.

In a [further exchange](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/7AZUGDUDXVOCOZWBZOKZY7VTONGO7KNH/), Leo Luo notes that the secret-key/message product in an NTRU construction makes the worst-case message quantifier especially relevant. The [ZEN team's detailed reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/5NWIBJAG6GXLFAXULECPIB2XQVKMXOKQ/) explicitly accepts the frozen reduction/model gap and reports revised first-failure lower bounds above its targets, together with separate average-message, independent-key worst-case, and worst-case DFR estimates. We have not reproduced those revised estimates. They do not change the Medium proof-gap classification of the submitted analysis.

### Proposed fixes

The team initially stated that it would clarify the quantifiers and assumptions, revise the concrete DFR and failure-attack analysis, and investigate both worst-case and independent-key proof approaches. Its 2026-10-30 announcement points to the [revised ZEN v2.0 specification](https://light-lattice.org/zen/specifications/20261030/ZEN-20261030.pdf) and says it now distinguishes average-case and worst-case failure probabilities. In a [2026-10-31 follow-up](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/3WCO47NOVLIYELKUXDNSB76LPXEAD3VU/), Leo Luo questions the revised worst-case DFRs (`2^-100`, `2^-127`, `2^-106`) and proposes a shifted-Gaussian failure-attack model giving 109, 176 and 138 security bits; he explicitly says the model's suitability remains unresolved and requests the team's derivation. This concerns the revised version only. Neither the revision nor that attack model has been evaluated here; the frozen-version classification is unchanged. In its [2026-11-11 reply](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QWJ7PMZKR3SKJNU2DEK6HSBVQDQLVKB5/), the team accepts that messages may correlate with the secret key. It announces, for the next revision, an asymptotic reduction for messages chosen efficiently from the public key, and more conservative parameter sets; neither is available for evaluation.

### Reproducing

```sh
python3 kem-41/reproduce_dfr_model.py
```

The script is the model published with the forum post, parallelized and given
assertions for all six reported pairs. It labels the second result as a model
lower bound on the per-key worst-case DFR required by the cited reduction.
NumPy is required; the calculation is CPU intensive.

## kem-41-2: Key generation ignores XOF failure and can return decryption keys sampled from stale stack data

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: ZEN-128, ZEN-256 and ZEN-512 reference implementations; optimized variants have the same error-discarding path by source inspection but were not run
Discovery: Moderate
Exploitation: Address-space exhaustion can make key generation sample an unwritten stack buffer; the demonstrated same-thread public-data call sequence permits decryption-key recovery, but no remote trigger or affected deployment is demonstrated
Credit: harry0597 (NGCC PKC Forum sender; signed Hui Wen and XingYu Wu), with DeepSeek assistance
Date: 2026-10-22
Original source: [Hui Wen and XingYu Wu's PKC Forum report](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MDKAVOLOV5VMHHZXAWCWGQTOBIQUB7B7/)
Follow-up source: [Correction of the ZEN-128 encapsulation claim](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XS5NSYQB2IES2J4Y4FDKFBXOFL6I5CKN/) and [ZEN team's revised-version announcement](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AZGO7YMBSBRJNAY55767GRFQW652UQNB/)

The supplied `pseudoXOF` returns an error without writing its output when an allocation fails (`auxfunc.c:482–498`). ZEN's `void zen_pseudoXOF` discards that return (`symmetric.c:13–22`), and `poly_generate_f` or `poly_generate_gf` samples the unwritten stack buffer (`poly.c:311–317` at 128, `:393–399` at 256, `:640–646` at 512). Key generation neither propagates the error nor rejects the resulting key (`pke.c:19–80`; `KEM_AlgorithmInstance.c:80–101` in the 128-bit reference tree, with corresponding paths at the other levels). The general defect is secret sampling from uninitialized memory; public recovery is the demonstrated case, when a preceding operation in the same thread leaves public-key data in that stack area. The flaw is in ZEN's error handling, not the placeholder XOF's cryptographic strength; any replacement that can fail without filling its output requires that error to be handled.

In an independent `-O2` reference build, a 64 MiB `RLIMIT_AS` and retained allocations caused real XOF allocation failures without interposition or candidate-code changes. The witness generates the preceding public key and the faulted key in one process and thread, with a public-key encryption in between to exercise the stack-reuse path. At all three levels, `kem_keygen` nevertheless returned success. A scan using only the preceding public key and the newly returned public key selected the decryption polynomial through the public relation `h·f = g` with small `g`. A key assembled from that polynomial, the returned public key, and a recomputed `H(pk)` decapsulated a fresh honest ciphertext to the sender's shared secret. The true decryption-secret prefix matched only as a final control; a wrong preceding public key and a normal key generation yielded no selected candidates. At ZEN-512, an additional failed allocation left the holder's stored `H(pk)` unwritten, so the returned holder key itself did **not** match the sender, while the publicly reconstructed key did. In a separate 24-seed ZEN-128 sweep, a counting-only allocation wrapper delegated every request to real `malloc`: 11 key generations returned vulnerable keys and 13 entered a retry loop. Smaller 256/512 sweeps also observed both outcomes. These are build- and memory-state-dependent observations, not a demonstrated way to exhaust a remote service.

The same unchecked wrapper also makes encapsulation return success after an XOF failure. We independently observed seed-independent faulted ZEN-128 PKE ciphertexts and a KEM shared-secret mismatch, but did **not** independently attempt the forum's plaintext or sender-session-key recovery from faulted encapsulations. The key-generation witness covers the primary consequence at all three levels.

Reclassified from High to Medium on 2026-11-23. In the demonstrated call sequence anyone can recover the faulted key from public data, but the failing allocation is inside the contest's provisional `pseudoXOF`, which a replacement need not have, and the attacker cannot cause the failure.

### Proposed fixes

The forum report proposes propagating XOF/hash failures through ZEN's samplers and KEM entry points, and not returning a key after an unwritten output is sampled. The ZEN team later announced that its [2026-10-30 v2.0 implementation package](https://light-lattice.org/zen/implementations/20261030/ZEN-20261030.zip) fixes the allocation-failure-induced uninitialized-memory issue in the x86 reference and AVX2 implementations; it says updates for the other platforms will follow. This is a pointer to the team's revision, not an evaluation of it; the frozen-version finding remains unchanged.

### Reproducing

```sh
sh kem-41/reproduce_keygen_fail_open.sh
```

The witness compiles each frozen reference tree with GCC `-O2` and no allocation interposition. It applies a 64 MiB address-space limit, retains ordinary small allocations, and checks public-only candidate selection, fresh decapsulation, a wrong-public-key control, and a normal-keygen control. It prints `CONFIRMED kem-41-2` for each level on the tested host. Stack overlap and the memory-exhaustion trigger can vary with build and host; an unsupported layout is reported as a skip.

## kem-41-3: Decoding stores each bit at a secret-selected address

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: ZEN_128, ZEN_256 and ZEN_512; reference and AVX2 implementations
Discovery: Moderate
Exploitation: Local address trace of one comparison bit per coefficient group on every decapsulation; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
`pke_dec` computes its simple decoding with masks, but uses the last comparison to choose where to write: `idx = (i & (-mask)) | ((i + ZEN_N4) & (~(-mask)))` followed by `t2[idx] = t1[i] & 1` (`pke.c:185–186` in reference ZEN_128; the other levels and the AVX2 tree have the same statements). The comparison is between distances computed from the ciphertext and the private key, so the address of each store is a secret-dependent choice between two locations a quarter of the ring apart.

An address-trace observer learns one comparison bit per group for every ciphertext it submits, before the validity decision. Key generation also reads an inverse table at an index formed from secret values (`ntt.c:341`). The specification describes the implementation as constant-time and validated with a dynamic tool. No oracle or recovery was built.

Constant-time fix (easy, hence Low): write both slots with masked values.

### Reproducing

```sh
sed -n '183,186p' kem-41/Implementations/Reference_Implementation/ZEN_128/pke.c
```

This is a source witness.

## kem-41-4: A weak-key failure search over 2^80 ZEN-512 public keys is estimated at 2^354

Severity: High
Status: Lead
Layer: Design
Affected: ZEN-512 parameters; the other rows were not analysed
Discovery: Non-trivial
Exploitation: Estimated 2^354.5 work for one decryption failure among 2^80 public keys, with 2^80 decapsulations per key; no failure was produced and no key recovery is shown
Credit: Chenyi Li, with GPT assistance
Date: 2026-11-26
Original source: [Chenyi Li's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/YSXCHC7DBSV436HRPINO5YL2UHOOUCJY/)

Table 2 (physical p. 24) prices a decryption-failure attack on ZEN-512 at 2^748.4 classical operations within 2^80 queries, counting one failure as success, for one key and uniform messages. Decryption works on `τ(g·s + f·U) + κ·f·m` before reduction modulo `q`, where `U` is the encryption error plus the compression error and, in blocks of four coefficients, `τ = 1 + Y²` and `κ = Y² + Y³` (§5.3). A message bit set to one thus adds `f2 + 2·f3 + f4` of its paired block of `f` to a sum that the failure bound of §5.3 compares with `q = 769`.

The post fixes 212 message bits to one and draws the other 300 at random. A key is weak when at least 34 of the 212 paired blocks have `f2 + 2·f3 + f4 ≥ 3`, which adds at least 102 to that sum; this has probability 2^-78.5. The attacker keeps a candidate ciphertext only if two squared norms of its own randomness, compression error and message pass thresholds. A fraction 2^-194.5 pass, and a kept candidate fails with probability 2^-80.0 on average over weak keys: one expected failure for 2^274.5 candidate encryptions and 2^80 decapsulations. Weak keys cannot be recognised, so the search runs on each of 2^80 public keys, about 2.8 of them weak, for 2^354.5 work against the 512-bit target. The post's quantum figure, 2^257.2, is above the 256-bit target.

The witness recomputes the post's figures to six decimals with its own enumeration. With the exact law of the `g·s` term in place of the post's Gaussian approximation, the failure probability is 2^-79.85. The limits are:

- **Query count.** The search makes 2^160 decapsulations, against an evaluation budget of 2^80. On a key drawn at random the same search fails with probability 2^-123.9, and a screen that 2^-843 of candidates pass still gives 2^-83.7, so the figure needs the key pool.
- **Average rate.** The failure probability is an average over weak keys; its spread over single keys was not computed.
- **Model.** Compression errors are taken as independent, with the law of a uniform input. The tested event is one that the specification's bound counts as a failure; the decoder was not run.
- **Outcome.** No failure was produced. One failure is the specification's own success criterion (§5.5), and no key recovery from failures is shown.

Hence High / Lead: the figure is not a below-target attack within the evaluation budget.

### Reproducing

```sh
python3 kem-41/reproduce_failure_search.py
```

The script needs NumPy and about 1 GB of memory and runs in about two minutes. It is an independent implementation that confirms the post's arithmetic in the post's model. The post's archive, `Zen-computation.zip`, was not downloaded or run.

## kem-41-5: Compress rounds five residues one step lower than Section 2.3 specifies

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ZEN_128, ZEN_256 and ZEN_512; all submitted trees (reference, AVX2, ARMv7, ARMv8, Cortex-M3/M4 and FPGA software) use the same map
Discovery: Trivial
Exploitation: An implementation written from the specification fails the submitted KATs and derives a different shared key from the submitted code on almost every encapsulation; no key, message or secret is exposed
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 12

Section 2.3 (physical p. 8) defines `Compress_{q,Mc}(a) = Round↓(Mc·a/q) mod Mc` with `Round↓(t) = ⌊t + 1/2⌋`; ciphertexts use `Mc = 256` and `q = 769`. The reference `poly_compress` computes `((a << 8) + 384) * 10908 >> 23` (`poly.c:590–593` in ZEN_128; the constants are 2727 and 21 at ZEN_256). This is a multiply-and-shift approximation of the exact quotient, which the comment above it still gives. Over all 769 residues the two differ only at a = 371, 374, 377, 380 and 383, where the code returns 123–127 and the specification 124–128. Decompress agrees with the specification.

A ciphertext avoids those residues with probability (764/769)^n: 3.5% at ZEN_128 and under 0.2% at the other sets. A build whose `poly_compress` divides exactly, with everything else unchanged, changed all 10 KAT ciphertexts of each set, and none of its KAT digests matched `kat.sha256`; the unmodified build matched. Over 200 seeds per set, its ciphertexts differed from the submitted code's in 194, 200 and 200 cases. Decapsulating the other build's ciphertexts gave a different shared key in exactly those cases, while each build agreed with itself. The rounding has no security effect.

Fix: divide exactly, as the comment does, in every tree, and regenerate the KATs; or specify the implemented map.

### Reproducing

```sh
sh kem-41/reproduce_compress_rounding.sh
```

The script compares both maps on every residue. For each reference set it then builds the unmodified tree and the exactly rounding copy, compares the canonical KAT digests with `kem-41/kat.sha256`, and cross-decapsulates 200 encapsulations each way. It takes about 25 seconds.

## kem-41-6: With a Z-shaped basis profile the primal attack puts ZEN-512 below its 512-bit level

Severity: Critical
Status: Lead
Layer: Design
Affected: ZEN-512 and ZEN-512-backup parameters (n = 2048, q = 769); all implementation trees
Discovery: Moderate
Exploitation: Estimated 2^497.1 (ZGSA shape) and 2^508.6 (CN11 simulator) operations for key recovery by primal BDD in the lattice-estimator's MATZOV gate-count model; its default GSA shape gives 2^530.5; not executed
Credit: Hugo Louiso and Jintai Ding (PQC-X), with AI assistance
Date: 2026-12-03
Original source: [GitHub issue #64](https://github.com/ngcc-dev/ngcc-harness/issues/64), finding 4

ZEN-512 key recovery is an NTRU instance: `h = g·f^-1` modulo `x^2048+1` and `q = 769`. Each coefficient of `f` and `g` is +1 or −1 with probability 3/32 each (Table 3, physical p. 25; in `ZEN_512`: `pke.c:28,55`, `poly.c:640–646` and `sample.c:35`). Section 5.5 (p. 23) costs it with the lattice estimator. Table 1 (p. 24) gives 526.2 bits in ADPS16 core-SVP, the model the specification treats as conservative, and 530.5 bits in MATZOV. The estimator at commit `53da598` reproduces both figures with its default GSA shape once its block-size cap of 1754 is raised; that commit differs from the cited `3e48ef4` only in packaging. At that optimum the GSA line ends about 2.5 bits below 1. A reduced basis of this q-ary lattice instead keeps flat runs at q and at 1, a Z-shape.

With the estimator's Z-shape models, the primal BDD attack costs 2^492.6 in core-SVP and 2^497.1 in MATZOV under ZGSA (block sizes 1681 and 1656). ZGSA is the shape of the estimator's own NTRU core-SVP mode. Under the CN11 BKZ simulator the attack costs 2^504.7 and 2^508.6. The uSVP variant is costlier under both shapes.

These are estimates. The margins below 512 (3.4 to 15 bits in MATZOV) are within the spread of the cost models, and block sizes near 1700 are far beyond any experiment. The submitters checked the Z-shape on BKZ runs up to dimension 256 only; those runs were not repeated. ZEN-256 falls below its level only in core-SVP, and ZEN-128 is not affected.

Fix: Choose ZEN-512 parameters whose primal estimate exceeds 512 bits under a Z-shape model.

### Reproducing

Install Martin Albrecht's [lattice-estimator](https://github.com/malb/lattice-estimator) at commit `53da5982597709ba0fdf94ea37a84d822310fd84`, then run with a Python interpreter that provides `sage.all`:

```sh
LATTICE_ESTIMATOR_PATH=/path/to/lattice-estimator \
  mamba run -n sage python kem-41/reproduce_zshape_estimate.py
```

The script checks the ZEN-512 parameters and sampler in the source, and the estimator commit. It raises the block-size cap in its own process only. It then prints the MATZOV primal BDD cost under GSA (the control, which must stay above 512), ZGSA and CN11. It takes about 20 seconds.

## kem-41-7: AVX2 ciphertext packing requires 32-byte-aligned caller buffers, and ZEN-128 key generation reads past a stack array

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: x86AVX2 ZEN_128, ZEN_256 and ZEN_512 (alignment); x86AVX2 ZEN_128 (over-read); the reference implementation is not affected
Discovery: Trivial
Exploitation: `kem_enc` and `kem_dec` crash on a ciphertext buffer that is not 32-byte aligned; key generation reads 256 bytes past a stack array; no memory corruption or disclosure
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-03
Original source: [GitHub issue #57](https://github.com/ngcc-dev/ngcc-harness/issues/57)

`poly_ciphertext_pack` and `poly_ciphertext_unpack` store and load the ciphertext with `_mm256_store_si256` and `_mm256_load_si256`, which require 32-byte alignment (`poly.c:1163,1174` in ZEN_128, `:2214,2225` in ZEN_256, `:2091,2102` in ZEN_512). `pke_enc` and `pke_dec` apply them to the `ct` buffer that the caller passes to `kem_enc` and `kem_dec` (`pke.c:148,163`). The API places no alignment requirement on `ct`; the submitted KAT program allocates it with `posix_memalign(…, 32, …)` (`KAT_KEM.c:37`). With the Makefile flags under GCC 15.2, and with Clang 21, a ciphertext buffer at 16 or 1 mod 32 made `kem_enc` die of SIGSEGV at all three levels. Decapsulating a valid ciphertext from such a buffer also killed `kem_dec`. With unaligned loads and stores both calls round-trip.

In ZEN_128, `poly_bit2byte_pack` always converts 256 coefficients into 32 bytes (`poly.c:845–880`), but key generation passes it the 128-coefficient array `f2` (`pke.c:24,88`). AddressSanitizer reports 32-byte reads past `f2` (`poly.c:860–861`). The 16 extra output bytes land in secret-key bytes that `kem_keygen` then overwrites with the public key (`KEM_AlgorithmInstance.c:87–92`). The corresponding accesses in encryption and decryption stay inside the wrappers' 48- and 32-byte buffers, so round trips are correct.

The demonstrated effects are a crash of valid calls and a discarded over-read, hence Low.

Fix: Use `_mm256_loadu_si256` and `_mm256_storeu_si256` on caller buffers, and bound the bit loops to `n/8` bytes.

### Reproducing

```sh
sh kem-41/reproduce_avx2_alignment.sh
```

The script checks the cited lines and builds the three AVX2 trees with the Makefile flags outside the source tree. It requires a crash in `kem_enc` and in `kem_dec` at offset 16, with an aligned buffer and a `loadu`/`storeu` copy as controls. A ZEN_128 AddressSanitizer build must report the `f2` read, with ZEN_256 as a clean control. It takes about 20 seconds.

## kem-41-8: ZEN-256's inverse NTT wraps 16-bit sums, and some honest encapsulations cannot be decapsulated

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: ZEN_256 reference (by source also its Cortex-M4 `ref` and FPGA-software copies) and, more rarely, x86AVX2 ciphertexts; ZEN_128 and ZEN_512 showed no wrap; ARMv7, ARMv8 and Cortex-M3 not checked
Discovery: Moderate
Exploitation: About one honest reference encapsulation in 1,800 gives a ciphertext that a conforming decapsulator rejects, and about one in 500,000 fails in the reference itself with `kem_dec` returning 0; whether it fails depends on the secret key; no key recovery attempted
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; self-failure rate and key dependence by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #76](https://github.com/ngcc-dev/ngcc-harness/issues/76)

`base_mul` returns sums of up to twelve Montgomery products without reduction (`ntt.c:114–199`, for example `:198`). `poly_intt` then adds them through seven butterfly levels in `int16_t` (`ntt.c:87–99`, stores at `:95–96`). Encryption and decryption call it right after `poly_basemul_ntt` (`pke.c:105–106`, `:133–134`), and the AVX2 code has the same structure (`poly.c:26–361`, `ntt.S:869`). A sum outside [−32768, 32767] wraps. Since 2^16 is not a multiple of q = 769, the wrap moves one ciphertext coefficient by about q/5.

GCC 15.2 and Clang 21 builds with the Makefile flags gave identical results. We compared them with a copy that replaces out-of-range sums by their residues:
- 15,705 of 28 million reference encryptions under 56 keys wrapped (2^-10.8). In 280,000 honest KEM trials, the reference and the exact copy each rejected the other's ciphertext in 153.
- 55 of the 28 million did not decrypt even with exact arithmetic: 8 of 15,519 with one wrap, and 45 of 182 with two. The reference re-encrypts to the same ciphertext, so these are its own failures, about 2^-19 per encapsulation. Table 2 (physical p. 24) gives log2(DFR) = −175.1 and counts a single failure as a successful attack.
- AVX2 ciphertexts differed from exact arithmetic in 7 of 280,000 trials, without self-failures, and 220 wraps during decryption never changed the message.

Whether a perturbed ciphertext decrypts depends on the secret key, which the encapsulator cannot evaluate, so each failure is a secret-dependent reaction. An encapsulator can also search messages offline for double wraps. No failure-based key recovery was attempted.

Fix: Reduce the `base_mul` outputs, as ZEN_512 does, and reduce within `poly_intt` and its AVX2 counterpart.

### Reproducing

```sh
sh kem-41/reproduce_intt_overflow.sh
NGCC_LONG=1 sh kem-41/reproduce_intt_overflow.sh
```

The script checks the cited lines and builds the reference (with GCC and, if present, Clang), the AVX2 tree and an exact copy. Three pinned seeds must make `kem_dec` return 0 with a different key in both reference builds while the exact copy round-trips them. 3,000 trials must show mutual rejection between the reference and the exact copy. It takes about 15 seconds; the long run adds 2 million encapsulations, about 2 minutes.

## kem-41-9: With Clang, decapsulation loads the returned key from an address chosen by the validity bit

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: ZEN_128, ZEN_256 and ZEN_512 x86AVX2 implementations, and reference ZEN_256 and ZEN_512, built with Clang and the Makefile flags; GCC builds and reference ZEN_128 are not affected
Discovery: Moderate
Exploitation: A local cache or address-trace observer learns whether each decapsulated ciphertext was rejected; no key recovery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #120](https://github.com/ngcc-dev/ngcc-harness/issues/120)

`kem_dec` ORs the differences between the received and re-encrypted ciphertexts into a validity bit `mask` (`KEM_AlgorithmInstance.c:170` in reference ZEN_128, `:161` in x86AVX2 ZEN_128) and selects each output byte with `ss[i] = (ssp[i] & (-mask)) | (kr[i] & (~(-mask)))` (`:174`, `:165`). The specification states that conditional operations use masks and that TIMECOP finds no secret-dependent conditional jumps or moves (physical pp. 24–25).

Clang 21.1.8 recognises the loop as a copy from one of two buffers. In the x86AVX2 builds with the Makefile flags (`-O3 … -flto`) it emits a `cmove` of the source pointer followed by `vmovups` from that pointer; in reference ZEN_256 and ZEN_512 at `-O2` it does the same with `movaps`. With the secret key marked undefined, Valgrind's memcheck reports "Use of uninitialised value of size 8" at the select line in these five builds, and in none of the GCC builds. At the load, a valid and a tampered ciphertext read addresses 2,720, 2,048 and 6,144 bytes apart in the x86AVX2 builds and 64 bytes apart in the reference builds, so in different cache lines. The instruction sequence is otherwise the same.

The validity bit is the plaintext-checking input of chosen-ciphertext side-channel attacks on FO-transformed KEMs, although a party that encapsulated to the key can usually also learn it from whether the derived key is later used. No timing or cache signal was measured.

Fix: add a value barrier after the mask is formed, for example `__asm__("" : "+r"(mask));`.

### Reproducing

```sh
sh kem-41/reproduce_key_select_address.sh
```

The script checks the mask and select lines in the six x86 trees and builds x86AVX2 ZEN_128 and reference ZEN_256 with their Makefile flags under Clang and GCC. It requires the address report at the select line for Clang only, the `kem-41-3` decoder report in every build, and a clean Clang copy with the barrier. It takes about 15 seconds; `NGCC_LONG=1` covers all six trees in about 45 seconds.

## kem-41-10: The Cortex-M4 ZEN-256 code derives K and ρ from a 1024-bit hash output, so its sessions with other ZEN-256 code never agree

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ZEN-256 in the Cortex-M4 package (`crypto_kem/ZEN-256/m4` and its portable `ref` copy); the reference, x86AVX2, ARMv7, ARMv8 and Cortex-M3 ZEN-256 trees and the package's ZEN-128 and ZEN-512 are not affected
Discovery: Trivial
Exploitation: Honest sessions between Cortex-M4 ZEN-256 code and any other ZEN-256 implementation derive different keys while every call reports success; no secret is exposed
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-09
Original source: [GitHub issue #155](https://github.com/ngcc-dev/ngcc-harness/issues/155)

Algorithms 7 and 8 (physical p. 12) derive (K, ρ) ← H_m(m, H_pk(pk)), and §3.2 (physical p. 10) instantiates H_m with an SM3-based function. The reference ZEN-256 requests 96 bytes, `pseudohash((ZEN_SYM_LEN_BYTES+SEED_LEN_BYTES)*8, …)` (`KEM_AlgorithmInstance.c:108,125` in `kem_enc`, `:139,155` in `kem_dec`), and so do the x86AVX2, ARMv7, ARMv8 and Cortex-M3 trees. The Cortex-M4 package's `m4/KEM_AlgorithmInstance.c`, byte-identical to its `ref/` copy, requests `2 * ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES` = 128 bytes (`:101,112` and `:127,138`), the ZEN-128 layout. `pseudohash` then runs its 1024-bit construction, whose domain byte is 0x04 instead of 0x03 (`common/auxfunc.c:381,402` against `:309,330`), so K and ρ differ for the same m and H_pk(pk). Key generation is unchanged.

We built the reference with its Makefile flags and the package's portable `ref/` code with its `-O3` flags on x86 (GCC 15.2); the `m4/` assembly build was not run. From a shared DRNG seed both generated byte-identical keys. None of 50 encapsulations decapsulated to the same key in either direction, with `kem_dec` returning 0, while each build round-tripped all 50. A copy with the 96-byte length, and the package's ZEN-128 and ZEN-512, agreed in all 50.

K is still a full 32-byte SM3 output and ρ the next 64 bytes; nothing is shortened, constant or public, and the implicit-rejection key is unchanged. The effect is interoperability only.

Fix: Use `ZEN_SYM_LEN_BYTES + SEED_LEN_BYTES` for `kr` and for the `pseudohash` length in `kem_enc` and `kem_dec` of the package's ZEN-256 `m4/` and `ref/` files.

### Reproducing

```sh
sh kem-41/reproduce_m4_hm_length.sh
```

The script checks the cited lines and that the package's `m4/` and `ref/` files are identical, builds the reference ZEN_128/256/512 and the package's portable copies outside the tree, and runs one shared key with 50 encapsulations each way. ZEN-256 must agree in none, with identical keys and full self round trips; the 96-byte copy, ZEN-128 and ZEN-512 must agree in all. It takes about 16 seconds.

## kem-41-11: Four optimized ZEN trees drop the reference length checks, so short inputs are read past their end

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: ZEN_128, ZEN_256 and ZEN_512 in the Cortex-M4 package (`m4/` and its portable `ref/` copy), the Cortex-M3 and ARMv8 trees and the FPGA software; run for the Cortex-M4 `ref/` copies and the FPGA software, the others by source; the reference, x86AVX2 and ARMv7 trees are not affected
Discovery: Trivial
Exploitation: A caller-supplied public key, secret key or ciphertext shorter than its fixed size is read out of bounds and the call returns 0; no disclosure shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; Cortex-M3, ARMv8 and FPGA-software scope by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #229](https://github.com/ngcc-dev/ngcc-harness/issues/229)

The reference `kem_enc` returns −2 unless `pk_len_bytes` equals the public-key size, and `kem_dec` returns −3 unless `sk_len_bytes` and `ct_len_bytes` match (`Reference_Implementation/ZEN_128/KEM_AlgorithmInstance.c:114,149`). The x86AVX2 and ARMv7 wrappers do the same. The Cortex-M4 package's wrappers (`crypto_kem/ZEN-<n>/{m4,ref}/KEM_AlgorithmInstance.c`), the Cortex-M3 wrappers and the FPGA software never use the three lengths, and the ARMv8 wrappers cast them to `void`. Each then hashes the full public key in `kem_enc` (`:110` in the Cortex-M4 ZEN-128 `ref/` copy). In `kem_dec` it decodes the full ciphertext (`pke_dec`, `:133`) and copies the rejection key from the end of the secret key (`:140`).

We built the Cortex-M4 `ref/` copies, with the package's `common/auxfunc.c` and `drng.c`, and the FPGA software on x86 with AddressSanitizer (GCC 15.2). At all three levels of both, a public key, secret key or ciphertext one byte short, in a heap buffer of exactly the declared length, was read past its end. The reads were in the public-key hash, in `poly_ciphertext_unpack` and in the secret-key copy. The calls returned 0, and full-length controls round-tripped with no report. The `m4/`, Cortex-M3 and ARMv8 builds need ARM assembly and were checked by source. Callers that pass complete inputs are unaffected.

Fix: Copy the reference wrapper's length checks into the affected wrappers, together with its writes of `*ss_len_bytes` and `*ct_len_bytes`, which the Cortex-M4, Cortex-M3 and FPGA wrappers also omit.

### Reproducing

```sh
sh kem-41/reproduce_short_inputs.sh
```

The witness checks all 24 wrappers by source and builds the six portable trees outside the repository. It requires a clean full-length round trip and the three over-reads at each level, and takes about 7 seconds.
