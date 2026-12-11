<!-- synchronized report: sign-31/report.md -->
Candidate: TSUOV
Family: Multivariate
Archive: [TSUOV.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/TSUOV.zip) (SHA-256: `7ab1effc5fe911c6ab9483ca44a9d9f6d6d911b03eee9f2873b384d97f9aee1d`)

## sign-31-1: A 512-bit prehash caps forgery security at 256 bits

Severity: Critical
Status: Confirmed
Layer: Design
Affected: TSUOV-512 specification, reference and optimized implementations
Discovery: Trivial
Exploitation: Approximately 2^256 hash evaluations
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21

TSUOV-512 claims 512-bit classical security and specifies `mu = Expand_mu(seed_pk || M)` as a 512-bit pseudohash. Only afterward does it hash `mu || salt` to the MQ target.

A generic collision in `Expand_mu` costs about `2^256` evaluations. The two colliding messages have the same `mu`, so the later salt produces the same target for both and a requested signature transfers unchanged. The PDF's own EUF-CMA bound includes a digest-collision term but does not reconcile this birthday ceiling with its claimed 512-bit classical security.

This is a specification-level design break, not an implementation-only truncation.

### Reproducing

```sh
python3 security/design_parameter_audit.py --report-id sign-31-1
```

The check verifies the TSUOV-512 construction on physical PDF pages 18–21 and 27–29 and the submitted 64-byte `mu` constant.

## sign-31-2: Secret-dependent echelon pivots during signing

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: TSUOV reference signer, all three parameter sets
Discovery: Trivial
Exploitation: Local timing side channel; no key recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23

The signing trapdoor builds a linear system from the private central map and fresh vinegar state. In `tsuov_core.c`, echelon reduction advances `j` until `EQN(j,c)` is nonzero (line 695), branches on rank (753, 785), and retries until consistency (984). These predicates contain secret intermediate values and control the signing execution trace. No full-key extraction or forgery from that trace is claimed; see `constant_time.md`.

Constant-time fix (moderate, hence Medium): use constant-time Gaussian elimination that adds candidate pivot rows under masks, a well-known technique in constant-time UOV and MAYO implementations. It processes every row at every step, a moderate cost; a retry on a singular system is the usual accepted exception.

### Reproducing

Inspect the included reference source at
`sign-31/Implementations/Digital_Signature-TSUOV-x86-Reference_Implementation/API_PKC/Implementations/Reference_Implementation/TSUOV_128/tsuov_core.c`,
lines 680–790 and 960–985, and trace the matrix construction from
`TSUOV_Sign`. The corresponding `tsuov_core.c` files for TSUOV_256 and
TSUOV_512 are also included for comparison. This confirms secret-dependent
control flow, not a measured remote timing exploit.

## sign-31-3: Allocation failure reuses a stale message representative

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All three reference and optimized TSUOV implementations
Discovery: Moderate
Exploitation: An attacker-supplied oversized message can induce acceptance of a prior signature on a different message under a constrained verifier
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FQMMQX3BFR473NUCIPK5IIFXKO3X6QKO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/6756633dfa096e729aeeb4dfce281ad5f345091f/tsuov-impl-failopen)

`Expand_mu` returns without changing its output when `malloc(seed_len+message_len)` fails (`tsuov_core.c:415–425`). Signing and verification do not propagate that failure. After one valid verification initializes the reused stack slot, forcing the allocation for a 256 MiB unrelated message to fail leaves the previous `mu` in place, and the prior signature is accepted for the new message in all six trees. Signing has an analogous stale-output path.

An attacker can choose the message length and exhaust a constrained verifier's allocation budget, then reuse a signature already checked in the same process. The accepted signature is on a new message, but the witness requires a memory limit and a primed stack; remote triggering and reliability outside those conditions are untested. The demonstrated forgery path with these preconditions is High.

### Reproducing

```sh
./sign-31/reproduce_implementation_findings.sh
```

## sign-31-4: Declared public-key and signature lengths are ignored

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All three reference and optimized TSUOV implementations
Discovery: Trivial
Exploitation: Out-of-bounds reads from short buffers and acceptance of trailing bytes; no disclosure demonstrated
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FQMMQX3BFR473NUCIPK5IIFXKO3X6QKO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/6756633dfa096e729aeeb4dfce281ad5f345091f/tsuov-impl-failopen)

`sig_verify` discards `pk_len_bytes` and `sn_len_bytes` and parses fixed-size fields (`SIG_AlgorithmInstance.c:100–118`). Short buffers therefore cause out-of-bounds reads; longer signatures with trailing bytes are accepted. AddressSanitizer reproduced the reads across all parameter sets and both implementation families. No memory disclosure, write, or control-flow effect follows from this length defect alone.

Reclassified on 2026-10-17 from Low to Medium. Appending arbitrary bytes to a valid signature yields distinct accepted signatures on the same message, an encoding alias rated Medium under an EUF-CMA-only claim. The short-buffer reads alone would remain Low.

### Reproducing

```sh
./sign-31/reproduce_implementation_findings.sh
```

## sign-31-5: Impossible-length input wraps the message allocation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All three reference and optimized TSUOV implementations
Discovery: Trivial
Exploitation: AddressSanitizer detects a heap write only when the caller claims a near-2^64-byte buffer it cannot supply
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FQMMQX3BFR473NUCIPK5IIFXKO3X6QKO/) and [pinned verification package](https://github.com/acprk/ngcc-round1-cryptanalysis/tree/6756633dfa096e729aeeb4dfce281ad5f345091f/tsuov-impl-failopen)

The same `Expand_mu` allocates `TSUOV_SEED_LEN + message_length` without checking addition overflow, then copies the public-key seed and the caller's message. A near-`SIZE_MAX` length wraps to a small allocation before the fixed seed copy already writes beyond it. AddressSanitizer confirms this in every parameter set and both implementation families. The trigger requires a caller to claim a message of at least `2^64 - TSUOV_SEED_LEN` bytes without providing such a buffer. That is not a valid message in a 64-bit address space, so no realistic remote write path is demonstrated; the missing length check is Low.

### Reproducing

```sh
./sign-31/reproduce_implementation_findings.sh
```

## sign-31-6: Noncanonical field encodings create signature and public-key aliases

Severity: Medium
Status: Confirmed
Layer: Design
Affected: TSUOV specification and all reference and optimized implementations
Discovery: Trivial
Exploitation: Distinct encodings of the same signature or public key; no fresh-message forgery
Credit: Zhenyu Xiong and Mingsheng Wang, with GLM-5.3 assistance; independently confirmed by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-10-05
Original source: [Xiong and Wang's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FQMMQX3BFR473NUCIPK5IIFXKO3X6QKO/) and [LK-PQC-Hunter's independent post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/URUZDSBCKZL4XEH7FC7RL6GNW75OG6GI/)

Five-bit field encodings do not reject the unused value 31 for `q=31`. Unpacking reduces it to zero, so changing zero coefficients to 31 in a signature or the `P3` portion of a public key preserves verification. The specification's `Unpack` step likewise has no canonical rejection and claims EUF-CMA only (Algorithm 3, physical p. 21; Theorem 6.12, p. 30). The 128/256 implementations additionally ignore final public-key padding bits.

All coefficient rewrites cross-verified between reference and optimized implementations for all three sets, with honest controls. Signature and public-key aliases undermine canonical identity and strong unforgeability, though the specification claims only EUF-CMA and no fresh-message forgery follows. As with other accepted encoding aliases, this is Medium.

### Reproducing

```sh
./sign-31/reproduce_implementation_findings.sh
```

## sign-31-7: The TSUOV-128 EUF-CMA proof loses its bound at 2^64 salt trials

Severity: High
Status: Proof gap
Layer: Design
Affected: TSUOV-128 specification and its reference and optimized parameter sets
Discovery: Trivial
Exploitation: Proof gap; no concrete forgery follows from the term alone
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

TSUOV-128 uses a 128-bit signature salt (specification §4.4; `tsuov_params.h:19,79`). Lemma 6.10 and Theorem 6.12 of the submitted specification bound the salt-collision game hop by `(Q_h + Q'_s)Q'_s 2^-λ`, where `Q'_s` counts all honest signer salt trials and `λ=128`. At `Q'_s=2^64` this term is already at least one even with `Q_h=0`. The bound becomes vacuous at the candidate's required per-key capacity of `2^64` messages and cannot substantiate security through the NGCC `2^80` chosen-message evaluation budget.

This is a shortfall in the submitted reduction; it does not establish a collision attack or a forgery against TSUOV-128.

### Reproducing

```sh
python3 sign-31/certify_salt_bound.py
```

The certificate checks the source salt width, locates the stated proof terms in the submitted PDF and evaluates the bound at `2^64` trials.

## sign-31-8: Ignored XOF failures give public-derived oil matrices and vinegars

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: TSUOV-128, -256 and -512, reference implementation (Performance_Optimized identical; the six optimized `tsuov.c` files have the same pattern by source)
Discovery: Moderate
Exploitation: If one helper allocation fails, key generation returns a key whose oil matrix is computable from public data, and signing returns a signature whose vinegars are public-derived, revealing the oil matrix; both give forgeries; no remote way to force the failure is shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; key-recovery consequences and witnesses by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-16
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2DM6N6LO35DZQZCXGJFJXLUZ4AABJPDC/)

`RejSampPRG_sm3` calls the contest's `pseudoXOF` without checking its status (`tsuov_core.c:409–411`); `TSUOV_KeyGen` is `void` (`:840`), and `sig_keygen` and `sig_sign` return 0 (`SIG_AlgorithmInstance.c:64,97`). When the helper's internal allocation fails it returns before writing, and the sampler's stack buffer keeps its previous contents.

- In key generation, `Expand_S` decodes the secret oil matrix from that buffer (`:493–514`). The stale bytes are the previous key's public `P1` expansion, or zero in a fresh process at 256 and 512. An attacker holding only public keys forged under the new key at all three levels after a previous key generation, and at 256 and 512 in a fresh process.
- In signing, `Expand_V` draws the vinegar values the same way (`:628–636`). They become zeros followed by public expansion data, and the call returns a valid signature. From that one signature the attacker solved the oil matrix and forged a fresh message at 128 and 256. At 512 the all-zero vinegars make signing loop without returning a signature.

The stale contents depend on the compiler's stack layout and on call history. The failing allocations are fixed-size buffers inside the helper; memory pressure or a resource limit is needed, and no remote method is shown. The candidate's defect is discarding the helper's status and returning success.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh sign-31/reproduce_stale_keygen.sh
sh sign-31/reproduce_stale_vinegar.sh
```

Each witness wraps `malloc` to fail exactly the targeted allocation, with unfaulted controls.

## sign-31-9: Concurrent verification shares the public key's P3 block, so an attacker's public key can make a forged signature verify

Severity: High
Status: Confirmed
Layer: Implementation
Affected: All three reference and optimized TSUOV implementations; forgery demonstrated for the TSUOV-128 reference implementation
Discovery: Moderate
Exploitation: In a process that also verifies under an attacker-supplied public key on other threads, a signature made without the victim's secret key verified under the victim's public key in 1.4–43% of attempts; single-threaded verification is unaffected
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; cross-key forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DF3QHFXTXB5CPEAYRPT5ANOAKKPQ7NS3/)

`sig_verify` decodes the public key's explicit `P3` block into a function-level `static TSUOV_P3 P3` (`SIG_AlgorithmInstance.c:109` reference, `:101` optimized, where the source comments "(but problematic in mult-thread environment)"). `TSUOV_Verify` then reads it while expanding each public matrix (`tsuov_core.c:1012`). Every call in a process shares that buffer, so a concurrent verification under another public key overwrites it mid-check. With four threads verifying honest signatures under two keys, built with the submitted `-O2` flags, 368–395 of 400 verifications failed at TSUOV-128, and most failed at the other levels and in the optimized tree. One thread, or four threads under one key, never failed.

The overwrite can also make a forgery verify. `Expand_PK` copies `P3[i]` into the oil block of each public matrix (`tsuov_core.c:570–572`), so for a fixed message, signature and public seed the verifier's output is affine in the `P3` entries. Knowing only the victim's public key, the attacker picks a message and a random signature, solves the resulting 88 equations over F31 in the 1,220 entries of `P3` (rank 88), and encodes the solution in its own public key. Verified alone, the signature is rejected under the victim's key. While other threads in the same process verify anything under the attacker's key, `sig_verify` with the victim's key accepted it in 14 to 426 of 1,000 attempts per run, with GCC 15.2 and Clang 21.1. With an honest second key in the other threads it was never accepted.

The ICCS API does not promise thread safety, and the single-threaded security game is unaffected. A verifier that checks signatures under attacker-supplied public keys in parallel threads nevertheless accepts forgeries on any message. Fix: decode `P3` into per-call storage. `sig_keygen` has the same static buffer (`:45` reference, `:46` optimized).

### Reproducing

```sh
sh sign-31/reproduce_thread_race.sh
```

The witness builds each reference level with the submission's flags and no sanitizer and counts honest rejections. It then constructs the TSUOV-128 forgery from the public key alone and counts acceptances with no other thread, with honest-key threads, and with attacker-key threads. Counts depend on thread scheduling; a run takes about 30 seconds.

## sign-31-10: The negated signature vector verifies because the verification map is homogeneous

Severity: Medium
Status: Confirmed
Layer: Design
Affected: TSUOV-128, -256 and -512 specification; reference and optimized implementations in both packages
Discovery: Trivial
Exploitation: From any valid signature (salt, s), anyone can form (salt, −s), a byte-distinct, canonically encoded signature on the same message; no fresh-message forgery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #167](https://github.com/ngcc-dev/ngcc-harness/issues/167)

TSUOV's central map is homogeneous (§2.4.1, physical p. 7). Verification (Algorithm 3, physical p. 21) sums only products of two signature blocks, `U_ij[r] = π_ℓ(s_iᵀ P_r) · π_ℓ(s_j)` for i ≤ j, weighted by powers of E. There is no linear or constant term, so P*(a·s) = a²·P*(s), and a = −1 leaves the result unchanged. Neither Unpack nor the verifier fixes a sign for s. The code follows the specification: reference `tsuov_core.c:1017–1042` and optimized `tsuov.c:740–767`, identical in both packages.

With our own keys, we replaced every coefficient c of s by (31 − c) mod 31 and kept the salt. The resulting signatures differed in bytes, every value stayed in 0–30, and all six reference and optimized builds accepted them at all three levels. The negated signature was rejected on a changed message. a·s for a ∈ {2, 11, 20, 29} was rejected, since only a = ±1 satisfies a² = 1 mod 31. Negating only the first of the k blocks was also rejected, because the cross terms change sign.

TSUOV claims EUF-CMA only (Lemma 6.10, physical p. 27; Theorem 6.12, physical p. 30). The alias signs no new message. However, every signature has a second accepted vector that the signer never produced, which breaks protocols that identify a signature by its bytes. The sign freedom is in the specified verification equation, not in a parser, so this is a Medium design issue.

Fix: fix a canonical sign, for example by negating s when its first nonzero coefficient exceeds 15, and have the verifier reject such signatures.

### Reproducing

```sh
sh sign-31/reproduce_negation_alias.sh
```

The witness checks the verifier source in all twelve trees. It builds the three reference trees with the Makefile flags and, on AVX2 CPUs, the three optimized trees with the CMake flags. From one fixed-seed key per tree it tests negated signatures and the three controls. It takes about 45 seconds.

## sign-31-11: The TSUOV-512 AVX2 verifier reads 16-bit sums as signed and rejects some honest signatures

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: TSUOV-512 optimized (AVX2) implementation in both packages; TSUOV-128 and -256 and the reference trees are not affected
Discovery: Moderate
Exploitation: About 0.3% of honest TSUOV-512 signatures are rejected by the AVX2 verifier and accepted by the reference verifier; no forgery or key recovery follows
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #169](https://github.com/ngcc-dev/ngcc-harness/issues/169)

`VECTOR_mul_MATRIX` (`fast_matrix_opt.c:62–102`) accumulates products with `_mm256_maddubs_epi16` in sixteen 16-bit lanes and forms `final0 = acc00 + 3·acc11` (:96). At TSUOV-512 the 230-entry rows are padded to 256 and summed in eight steps. A lane can therefore reach 59,520, because `Expand_PK` writes public entries as q − r, up to 31. The guard at :63 stops only rows of 291 or more. `hsum_avx2_epi16` then adds the lanes with `_mm256_madd_epi16(x, 1)` (:9), which reads each lane as signed. A lane above 32,767 loses 65,536 ≡ 2 (mod 31). One coefficient of `s_k1ᵀ P_i` in `TSUOV_Verify` (`tsuov.c:740`) is then wrong, and the signature is rejected. At TSUOV-256 and -128 a lane is at most 29,760 and 14,880.

We built the tree with the submitted CMake flags (`-O3 -mavx2 -flto`). Its verifier rejected 6 of 1,800 honest TSUOV-512 signatures (60 own keys; 95% interval 0.12–0.73%). The reference tree, built with its Makefile flags, produced byte-identical keys and signatures and accepted all six. An instrumented copy's lane counts matched an exact model, which predicts 4.5·10⁻³ wrapped lanes per verification. Key generation (`tsuov.c:488–489`) and signing (:592–596) use the same helpers, but the model predicts about 10⁻⁶ wrapped lanes per call. None occurred in 19 million key-generation sums and 63 million signing sums.

Verification uses only public data, so the rejections reveal nothing secret. A signer can grind for a signature that one tree accepts and the other rejects. This is an interoperability failure in a supported build, so it is Low.

Fix: zero-extend the lanes in `hsum_avx2_epi16`, or widen to 32 bits every four steps, and base the guard on the signed range.

### Reproducing

```sh
sh sign-31/reproduce_avx2_hsum_sign.sh
```

The witness checks the cited lines. It runs the shipped `VECTOR_mul_MATRIX` on all-30 inputs at N = 230, 119 and 64 against an exact sum. It then replays a fixed-seed key whose sixth signature the AVX2 verifier rejects, with the reference build and a zero-extended copy as controls. It needs AVX2 and takes about 35 seconds.

## sign-31-12: Signing multiplies by E and eliminates rows through GF(31) tables indexed by secret values

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: TSUOV-128, -256 and -512 signing, reference and optimized implementations in both packages (the row table only in the optimized trees)
Discovery: Trivial
Exploitation: A local branch or cache trace shows whether each wrapped coefficient in the E-multiplication is at least 16, and the cache line of each elimination multiplier's table row; no measured channel or recovery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #171](https://github.com/ngcc-dev/ngcc-harness/issues/171)

Signing builds its linear system from the secret oil map and the per-signature vinegar (Algorithm 2, physical p. 20) and multiplies the resulting vectors and matrices by powers of the companion matrix E. Each wrapped coefficient u is multiplied by the constants of g(z) with `(u < 16) ? cX_T0_data[u] : cX_T1_data[u]`. This is at reference `tsuov_core.c:253–255` and `:289–291`, and optimized `multiply_E.c:197–199` and `:288–290`, where the scalar tail handles what the 32-byte vector loop (:160, :261) leaves. GCC 15.2 compiles each select to `cmp reg,0xf` and a conditional jump with the Makefile and CMake flags. In our binaries the two table halves in use lie in different 64-byte lines. The optimized `LU_decompose` also scales and eliminates rows through the 31 × 32-byte table `gf31_mul_lut[scalar]` (`linear_algebra.c:22`), indexed by the pivot inverse (:148) and by each multiplier `EQN(j, c)` (:150–153). One cache line holds two rows.

We marked `seed_sk` or the DRNG state as undefined and signed once at TSUOV-128. Valgrind memcheck reported secret-dependent branches and load addresses at these lines in both trees, and at `gf31_mul_scalar_128` in the optimized tree. It reported nothing when nothing was marked. TSUOV-256 and -512 were checked by source and machine code only. No timing or cache trace was measured, and no route from these bits to the key is known.

The tables equal cX·u mod 31 for every u, so an arithmetic multiply gives identical output. With no measured channel and a local repair, this is Low.

Fix: replace each select with `Fq_mul(cX, u)`, and multiply rows by the secret scalar arithmetically instead of selecting a table row.

### Reproducing

```sh
sh sign-31/reproduce_multiply_e_tables.sh
```

The witness checks the source in all twelve trees and the branch in both TSUOV-128 binaries. It runs memcheck on one signature with nothing, `seed_sk` or the DRNG state marked secret; the unmarked run must be clean. Valgrind and AVX2 are required, and it takes about 30 seconds.
