<!-- synchronized report: sign-32/report.md -->
Candidate: UVW
Family: Code-based (Wave-type, syndrome decoding over F3)
Archive: [UVW signature.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/UVW%20signature.zip) (SHA-256: `bbfa8dad5ee57083578b50b9937e773e6158f72646e825da3d3265cc00cb1294`)

Further analysis: [generic decoding and parameter estimates](https://github.com/ngcc-dev/ngcc-harness/blob/main/sign-32/decoding_analysis.md) give context but establish no additional finding.

## sign-32-1: Every signature is accepted

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference and optimized implementations, all three parameter sets (six wrappers)
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-21
Follow-up source: [LittleQ's PKC Forum post, 2026-09-23](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VT73TSZCRZVPPQDP3B4NBVVRRF36XVJ6/)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §15](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

The internal `uvw_verify` routine computes the intended verification predicate. The API wrapper converts that result to `0` or `-1`, stores it in a local variable, and then unconditionally returns `0`.

Consequently, invalid signatures and modified messages that reach the final return are reported as valid. The modified-message witness reproduces on the 128- and 256-bit reference instances; some malformed signatures instead crash as described in `sign-32-2`. No cryptanalysis or signing query is required.

Follow-up analysis: [LittleQ reported on 2026-09-23](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/VT73TSZCRZVPPQDP3B4NBVVRRF36XVJ6/) that all six submitted wrappers discard `uvw_verify`'s result. We source-checked the three optimized variants: each also computes `result` and unconditionally returns `0`. This extends the source-confirmed scope to both implementation families; the local runtime witness still uses reference builds, and 512-bit key generation was too slow for that witness.

This permits universal forgery through the submitted API and directly violates the claimed EUF-CMA security.

The wrapper must return the computed verification result rather than an unconditional success value. Tests must include invalid signatures and modified messages, not only valid KAT signatures.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C sign-32
tools/ngcc_attack sig-accept-all sign-32/lib/libUVW-128.so
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## sign-32-2: Malformed signature headers crash the verifier or make it read past the signature

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-128, -256 and -512, reference and optimized implementations
Discovery: Trivial
Exploitation: An all-zero signature crashes the verifier; a full-length signature with an oversized length field makes it read up to 23,343 bytes past the signature before rejecting it, or crash if the signature ends at an unmapped page; no disclosure shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; root-cause and six-tree extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-09-21
Follow-up source: [GitHub issue #69](https://github.com/ngcc-dev/ngcc-harness/issues/69)

A UVW signature starts with a 12-byte header that repeats the six parameters `lambda`, `n`, `k`, `k1`, `k2` and `w` as 16-bit fields. `sig_verify` ignores both length arguments and calls `deserialize_sn`, which uses `lambda` and `k` from this header as copy lengths (`SIG_AlgorithmInstance.c:94–106` in all six trees). It copies `lambda/8` bytes into `r` (line 98), and `8·alloc` bytes into each half of `e` (lines 102 and 104), where `vf3_init` sets `alloc = 1 + (k − 1)/64` (`fq_arithmetic/vf3.c:47`). The header is compared with the public key's parameters only afterwards, in `uvw_verify` (`uvw.c:508`).

With 16-bit fields, the copies reach 24,587 bytes from the start of a signature of 1,244, 2,444 or 4,956 bytes. We set only `lambda`, or only `k`, to 0xffff in an otherwise well-formed signature and built all six trees with the Makefile flags. Every tree crashed when the signature ended at an unmapped page. With zero bytes after it, verification completed and `uvw_verify` rejected the signature at the parameter comparison. With both fields set, UVW-128 read exactly 23,343 bytes past the signature. AddressSanitizer reports 8,191- and 8,192-byte reads past an exactly sized heap copy in `deserialize_sn`. The bytes read are discarded with the rejection.

An all-zero signature has `k = 0`. `vf3_init` then computes `(size_t)0 − 1`, so `calloc` fails for 2^58 words, and the copy to the null pointer crashes all six trees with SIGSEGV. This happens while decoding, before the public key is used. By source, `deserialize_pk` trusts the public-key header in the same way; that path was not exercised.

Fix: Reject a public key or signature whose length or header differs from the instance parameters before decoding it.

### Reproducing

```sh
tools/ngcc_attack sig-accept-all sign-32/lib/libUVW-128.so
sh sign-32/reproduce_header_overread.sh
```

The first command records `all-zero signature CRASHED the verifier`. The script builds a driver against each of the six trees with its Makefile flags. A header with a changed `w`, which sets no length, is the control: it completes at the page boundary and is rejected. The script requires the two faults, the rejections when zero bytes follow, the all-zero crash and, where available, the AddressSanitizer reads. `uvw_verify` is wrapped at link time only to record the decision that `sig_verify` discards. It takes about 100 seconds. `NGCC_LONG=1` adds an honest UVW-128 signature, which takes about one more minute.

## sign-32-3: Pair-correlated signatures recover an equivalent UVW-128 or UVW-256 signing key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: UVW-128, -256, and -512 specify the forced-pair sampler; practical recovery was demonstrated for UVW-128 and UVW-256
Discovery: Non-trivial
Exploitation: 300 known-message signatures; public recovery and one forgery in about one minute after collection
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-27
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/SDUWEI2UT7BAEIDNVKTSMJF3YYJXUDFQ/)

The UVW specification samples the support as paired nonzero coordinates in Algorithm 5 step 3 (p. 10), maps that structured vector through the long-term secret monomial transformation in Algorithm 6 steps 16–18 (p. 13), and verifies its public syndrome and weight in Algorithm 8 (p. 14). This contradicts the p. 10 claim that the result is indistinguishable from a random large-weight vector: the hidden pairing is preserved for the lifetime of the key. The three sets use the same construction with `r1 = 3250`, 3167, and 6434, respectively.

From 300 known-message UVW-128 signatures, the released attack identifies enough high-confidence pairs to span a 1,600-dimensional public subspace; quotienting the 9,700 public columns by that subspace recovers all 4,850 hidden pairs and their relative scales. The recovered structure supplies an equivalent decoder and a fresh-message signature satisfying the intended weight-8,633 verification equation.

We independently replayed the public evidence: the attack recomputed its candidates from 300 public error vectors, obtained rank 1,600, recovered 4,850/4,850 pairs, constructed the equivalent decoder, and produced the exact 1,244-byte API signature. The intended `uvw_verify` predicate accepted it and rejected the same signature on a changed message. The forged signature therefore passes the intended verification predicate. The released experiment covers one fixed UVW-128 key, so no key-averaged success probability is claimed.

Extended on 2026-10-17 (Markku-Juhani O. Saarinen, with AI assistance): an independent implementation of the attack recovers an equivalent UVW-256 key. Because the ratios `k1/(n/2)` and `k2/(n/2)` are the same in all three sets, every hidden pair has the same per-signature joint distribution. Over 16 UVW-256 signatures we measured both-zero, one-zero, equal and negated fractions of 0.044, 0.133, 0.352 and 0.472. A uniformly random weight-`w` vector gives 0.012, 0.196, 0.396 and 0.396. The weight `t` in DecZ is drawn uniformly from `[0,k2]` (`uvw.c:155`), and the signer rejects only on total weight (`uvw.c:340–343`). We generated a deterministic UVW-256 key and 308 honest signatures with a temporary build of the frozen reference code, in which only the matrix inverse used by key generation was replaced by an output-identical routine. A pair-likelihood score over the public full error vectors spanned the hidden pair subspace. Quotienting the 19,200 public columns then recovered all 9,600 hidden pairs with their relative scales. The resulting equivalent key signed a fresh message, which the intended `uvw_verify` accepted; the same signature on a changed message was rejected. Uniformly random weight-`w` vectors through the same scoring gave no true pair and did not span the subspace. The secret permutation was used only to score the result. This is one key, and signing dominated the 13-minute run on 28 cores. UVW-512 shows the same measured pair distribution in 28 signatures, but we did not attempt recovery for it.

### Reproducing

```sh
sign-32/reproduce_pair_leakage_forgery.sh
```

The wrapper downloads and hash-checks Feussner's [package at commit `91f2ddf`](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/91f2ddf0590a24ad39afc2ce2ee4f2627ec54726/UVW), compiles the public recovery against the frozen local UVW source, and recomputes the public candidate list. It checks the recovered rank and pair set, fresh-message acceptance, changed-message rejection and exact API encoding. The likelihood scores are floating-point values, so the wrapper intentionally does not require a byte-identical score table across NumPy and BLAS versions. It needs Python with NumPy; regenerating the 300 signatures is documented in the pinned package but is not part of this approximately one-minute replay.

```sh
sh sign-32/reproduce_uvw256_pair_recovery.sh
NGCC_LONG=1 NGCC_SAGE_PYTHON=/path/to/python sh sign-32/reproduce_uvw256_pair_recovery.sh
```

By default, the UVW-256 script signs 16 messages with a temporary build of the frozen reference signer. It compares the hidden-pair joint distribution with the forced-pair model, and uses random coordinate pairs as the uniform control. This takes about 90 seconds on 8 cores, and the secret permutation is used only to locate the pairs. `NGCC_LONG=1` adds key generation, 308 signatures, public scoring, full pair recovery, equivalent-key construction and a fresh-message forgery checked with `uvw_verify`, together with the changed-message and uniform-vector controls. That run needs NumPy and took 13 minutes 21 seconds on 28 cores.

## sign-32-4: UVW-Sign resets the external DRBG for deterministic matrix expansion

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: UVW-128, -256 and -512 reference implementations
Discovery: Trivial
Exploitation: Signing and verification depend on the particular external RBG stream; the frozen submitted build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03

`generate_f3_matrix` builds a local seed-and-nonce value, resets an external `DRNG_ctx`, and draws the matrix from it (`SIG_AlgorithmInstance.c:106–123`). Key generation, signing and verification all regenerate protocol matrices through this path. Their agreement therefore depends on the exact ICCS DRBG mapping rather than on a scheme-defined XOF.

The specification defines this expander itself, a PRNG "constructed based on the Chinese national standard SM3-DRNG" with an explicit seed-and-nonce input and conversion to F3 elements (§1.5, physical p. 12); calling that internal expander a PRNG is only a labeling matter. The defect is in the code, which wires the expander to the external ICCS RBG interface (`drng.c`, identical to the supplied API copy) instead of building it as an internal function. The three archived implementations are self-consistent. This is a Low interoperability dependency; no additional forgery is claimed.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id sign-32-4
```

## sign-32-5: The F3 decoder accepts an unused trit code and padding bits, so signatures and public keys have aliases

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: UVW-128, -256 and -512, reference and optimized implementations (padding aliases at UVW-128 and UVW-512 only)
Discovery: Moderate
Exploitation: Swapping the two bit planes of a signature's error vector, or setting its padding bits, gives a byte-distinct signature that the verification predicate accepts for the same message; public keys have aliases too; no fresh-message forgery
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #131](https://github.com/ngcc-dev/ngcc-harness/issues/131)

UVW claims EUF-CMA (§3.1, physical p. 21) and defines `pk = R` and `σ = (e, r)` over F3 (Algorithms 6–8, pp. 13–14). The code stores each vector as two 64-bit bit planes `(r0, r1)`, writing 0, 1 and 2 as (0,0), (1,0) and (1,1) with zero padding, and `deserialize_pk` and `deserialize_sn` copy the words unchecked (`SIG_AlgorithmInstance.c:68–79,94–106`). `vf3_get_element` returns `r0 + r1` (`fq_arithmetic/vf3.c:110–115`), which the transpose and the vector–matrix product use (`mf3.c:147–175`), and `vf3_hamming_weight` counts `r0 | r1` masked to the length (`vf3.h:226–238`, optimized `:42–64`). The code (0,1) therefore reads as 1 and padding bits are never read. In an honest signature `r1` is a subset of `r0`, so swapping the planes of `e` recodes every 1 as (0,1) and leaves `uvw_verify` (`uvw.c:507–532`) with the same inputs.

`sig_verify` discards `uvw_verify`'s verdict and returns success, so we recorded the verdict itself. For an honest UVW-128 key and signature, reference and optimized builds accepted the plane-swapped signature, the signature with its 28 padding bits set, and a public key with every row's planes swapped and padding set. A changed message, one changed trit of `e` and the negated key were rejected. Key and signature pairs constructed to satisfy the verification equation gave the same results at all three levels in both trees; UVW-256 (k = 9600) has no padding bits. The honest UVW-128 signature, with 2,158 ones, has 2^2186 accepted encodings.

Fix: When decoding, reject any word with `~r0 & r1` nonzero or a set bit past the vector length.

### Reproducing

```sh
sh sign-32/reproduce_trit_aliases.sh
```

The script builds UVW-128 and UVW-256 in both trees with their Makefile flags and wraps `uvw_verify` at link time only to record its verdict. It uses constructed pairs and requires each alias to be accepted and each control rejected; it takes about 40 seconds. `NGCC_LONG=1` adds UVW-512 and honest UVW-128 key pairs in both trees (about 5 minutes).

## sign-32-6: A failed matrix-DRBG instantiation in key generation publishes a key that anyone can sign for

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: UVW-128, -256 and -512, reference and optimized implementations by source; run at reference UVW-128
Discovery: Moderate
Exploitation: If the DRBG seed allocation for the monomial matrix fails during key generation, sig_keygen returns 0 with a public key built from the public zero-state matrix; the owner's signatures fail the intended verification, and anyone builds an equivalent key from the public key and forges; a failure while signing returns an invalid signature as success; no way to force the failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; forgery by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #240](https://github.com/ngcc-dev/ngcc-harness/issues/240)

Algorithm 6 expands H_X, H_Y, H_Z and the monomial matrix D from seed ‖ nonce (lines 5–17, physical p. 13). `init_seeded_drng_nonce` instantiates a local DRBG for each and discards the status (`SIG_AlgorithmInstance.c:113`), and `generate_f3_matrix` and `generate_dp_matrix` draw from it anyway (`:116–143`). `SM3_DRNG_Instantiate` clears the context before its seed allocation of 55 bytes (66 at UVW-512) and returns on failure (`drng.c:243–248`), so that matrix becomes the one the all-zero state gives. Key generation and signing return 0 (`:399`, `:583`).

In the witness, failing D's instantiation in the successful key build returned the unfaulted secret key with a different public key, under which the owner's signatures fail the intended `uvw_verify`; the shipped `sig_verify` accepts every signature. The zero-state D0 is public. Pairing the public columns that D0 maps from positions i and i + n/2 spanned the expected 1,600 dimensions and gave an equivalent (U|U+V) key, which signed a fresh message that `uvw_verify` accepted and rejected on a changed message. Against an unfaulted key the same pairing spans 4,849 dimensions and gives nothing. With every matrix instantiation of `sig_sign` failing, the call returned 0 with a signature that `uvw_verify` rejects. Failures in H_X, H_Y or H_Z were not analysed.

The failing allocation is a fixed-size buffer inside the contest's `drng.c`; memory pressure or a resource limit is needed. The forgery capability lasts as long as the key is trusted. The candidate's defect is discarding the DRBG status.

Fix: Propagate the `init_random_number` status through the matrix generators, `try_build_keypair`, `rebuild_for_sign`, `sig_keygen` and `sig_sign`, or expand the matrices with a specified XOF that does not allocate.

### Reproducing

```sh
sh sign-32/reproduce_matrix_drbg_fault.sh
NGCC_LONG=1 sh sign-32/reproduce_matrix_drbg_fault.sh
```

The witness builds UVW-128 with `init_random_number` and `malloc` wrapped, and runs the faulted key generation with the forgery and an unfaulted control in parallel (about 80 seconds). `NGCC_LONG=1` adds signing with every matrix instantiation failing (about one minute more).

## sign-32-7: Global `uvw_drng` pointer is reassigned to a stack-local DRNG context, corrupting concurrent calls and leaving a dangling stack pointer

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) during concurrent sig_sign or sig_keygen calls (and later single-threaded sig_sign/sig_keygen calls after a race leaves uvw_drng dangling); purely single-threaded processes and concurrent sig_verify calls are not affected
Discovery: Trivial
Exploitation: Under mutex-serialised get_random_number without sanitizers, concurrent sig_sign calls return 0 with 100% invalid signatures (40/40 Reference, 20/20 Optimized), concurrent sig_keygen calls produce broken key pairs (9/12 Reference, 11/20 Optimized), and 3/6–8/10 raced pairs leave uvw_drng permanently dangling on return — causing delayed SIGSEGV (5/5 dangling runs after stack-cache eviction) or silent 64-byte overwrite inside an unrelated live thread's stack (3/3 dangling runs); zero key collisions, cross-key accepts, or forgeries were observed in the tested runs
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; unsanitized mutex-serialised DRNG verification, post-return SIGSEGV/stack-clobber demonstration and _Thread_local control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #358](https://github.com/ngcc-dev/ngcc-harness/issues/358)

`SIG_AlgorithmInstance.c:19` defines the global pointer `DRNG_ctx *uvw_drng = &drng_algorithm;` (`SIG_AlgorithmInstance.h:17`: `extern DRNG_ctx *uvw_drng;`). `generate_f3_matrix` (`:116–123`) and `generate_dp_matrix` (`:135–143`) save `saved_drng = uvw_drng`, point `uvw_drng = &local_drng` to a stack-local `DRNG_ctx`, run `init_seeded_drng_nonce(&local_drng, ...)` and matrix/monomial generation (which read `uvw_drng` in `uvw.c:8–31`, `fq_arithmetic/vf3.c:35–39`, and `fq_arithmetic/dp.c:11–21`), and then restore `uvw_drng = saved_drng`. This pattern is identical across all six submitted trees (`sig_keygen` at `:328–367` in Reference UVW-128/256 and `:305–344` in Reference UVW-512 and all Optimized trees; `sig_sign` at `:562` in Reference UVW-128, `:541` in Reference UVW-256, and `:518` in Reference UVW-512 and all Optimized trees). Under concurrent `sig_keygen` or `sig_sign` calls, threads draw from the wrong DRNG context, and when one thread saves `uvw_drng` while it points to another thread's `local_drng` and restores it after that thread returns, `uvw_drng` is left permanently dangling into a dead stack frame. `sig_verify` uses `pseudoXOF` only and does not touch `uvw_drng`.

Purely single-threaded processes (without a prior concurrent race) are unaffected because neither matrix helper has early returns, `longjmp`, or reentry: single-threaded controls produced `4/4` valid signatures under `uvw_verify` (wrapped via `-Wl,--wrap=uvw_verify` because `sig_verify` discards `uvw_verify`'s result per `sign-32-1`), `0` dangling pointers, and `0` AddressSanitizer (`detect_stack_use_after_return=1`) errors, while concurrent `sig_verify` was `40/40` exact. In unsanitized audit runs with shipped compiler flags and `get_random_number` mutex-serialised (`-Wl,--wrap=get_random_number`), `UVW-128` Reference (`-O2`) returned `rc = 0` with `40/40` invalid signatures across 20 concurrent `sig_sign` pairs (`8/20` pairs left `uvw_drng` permanently dangling, `0` forged or cross-key accepts) and `9/12` broken key pairs across 6 concurrent `sig_keygen` pairs (`3/6` dangling, `0` identical `pk`/`sk`/`seed`, `0` cross-key accepts); `UVW-128` Optimized (`-O3 -march=native`) returned `rc = 0` with `20/20` invalid signatures across 10 concurrent `sig_sign` pairs (`5/10` dangling) and `11/20` broken key pairs across 10 concurrent `sig_keygen` pairs (`8/10` dangling, `0` identical or cross-key accepts). In post-race impact tests without sanitizers (`UVW-128` Reference `-O2`, mutex-serialised), evicting glibc's pthread stack cache via dummy threads left `uvw_drng` dangling in `5/8` trials and `5/5` of those crashed with `SIGSEGV` (`rc = 139`) on the next single-threaded `sig_sign()`; when unrelated threads reused cached pthread stacks holding canary words, `3/8` trials left `uvw_drng` dangling and `3/3` silently overwrote `8 × uint64_t` (64 bytes) in a live thread's stack while returning `rc = 0`. Separate sanitizer runs confirmed the defect: AddressSanitizer (`detect_stack_use_after_return=1`) reported `stack-use-after-scope` on `local_drng` (`SIG_AlgorithmInstance.c:117,136`), and ThreadSanitizer (global-only DRNG lock) reported 28 data-race warnings on `local_drng`. Declaring `uvw_drng` as `_Thread_local` resolved every failure: `20/20` concurrent signs and `8/8` concurrent key pairs verified, with `0/14` dangling pointers, `0` crashes or stack overwrites, and `0` ASan/TSan warnings.

No forgery, key collision, or secret disclosure was observed in the tested runs, the ICCS API does not promise thread safety, and purely single-threaded processes are unaffected; severity is therefore Low under the concurrent-calls classification (parallel to `kex-08-7` and `sign-26-12`).

Fix: Pass `DRNG_ctx *` explicitly as a parameter to `generate_f3_matrix`, `generate_dp_matrix`, `mf3_random`, `dp_random_non_zero`, `dp_shuffle`, and the `uvw.c` PRNG helpers (or declare `uvw_drng` as `_Thread_local`).

### Reproducing

```sh
sh sign-32/reproduce_uvw_drng_race.sh
```

The default witness audits `SIG_AlgorithmInstance.{c,h}`, `uvw.c`, `fq_arithmetic/vf3.c`, and `fq_arithmetic/dp.c` across all six submitted trees, then builds unmodified `Optimized_Implementation/UVW-128` (`-O3 -march=native -mtune=native -DUSE_API_PKC`) and a `_Thread_local uvw_drng` fixed copy without sanitizers, wrapping `get_random_number` and `init_random_number` with a mutex and `uvw_verify` to record the true verification verdict. After generating two deterministic key pairs in parallel, it runs a single-threaded control (`uvw_verify` valid, cross-key rejected, `0` dangling), 5 concurrent `sig_sign` pairs (10 signatures, guarded by `alarm()` against corrupted-matrix decoding spins, asserting invalid `uvw_verify` hits with `rc = 0`, `0` cross-key accepts, dangling `uvw_drng`, and `SIGSEGV` `rc = 139` on a subsequent single-threaded `sig_sign()` after stack-cache eviction, with a 4-pair fallback if no pair dangles), and a `_Thread_local` control of 2 concurrent `sig_sign` pairs (`4/4` valid, `0` cross-key accepts, `0` dangling). It needs `gcc` and takes about 25–30 seconds.

## sign-32-8: `uvw_hash_read` discards `pseudoXOF` allocation failures, enabling silent zero-syndrome cross-message acceptance under two-sided memory limits

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: All six submitted UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) during sig_sign and sig_verify (uvw_verify); sig_keygen does not call uvw_hash_read
Discovery: Trivial
Exploitation: Every candidate-owned allocation in the inspected hashing/syndrome path crashes (SIGSEGV), while every silent rc=0 failure occurs in contest helper auxfunc.c:pseudoXOF (capped at Medium). Because uvw.c:61 sizes ctx->xof_len and both pseudoXOF allocations by max(msg_len, 65536), under two-sided RLIMIT_AS memory limits on 80 MiB messages (no malloc wrapper), pseudoXOF fails naturally leaving OS-zeroed mmap memory in xof_buf: sig_sign emits bit-identical zero-syndrome (s=0) signatures for distinct messages M1 != M2, and a simultaneously memory-limited uvw_verify accepts M1's signature for M2 (matching sign-33-13); against an unfaulted uvw_verify, faulted signatures are rejected (0/3 tested), and one-sided faulted uvw_verify rejected honest signatures across all six trees
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; unmodified glibc heap audit, uvw_verify verification, message-sized RLIMIT_AS two-sided cross-message demonstration and patched control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #368](https://github.com/ngcc-dev/ngcc-harness/issues/368)

All six submitted UVW trees (`{Reference,Optimized}_Implementation/UVW-{128,256,512}`) share byte-identical `uvw.c:44–120` and `auxfunc.c:482–530`. `uvw_hash_read` (`uvw.c:58–80`) returns `void`, sizes `ctx->xof_len = max(ctx->msg_len, 65536)` (`:60–62`), allocates `ctx->xof_buf = malloc(ctx->xof_len)` (`:63`), and calls the contest helper `pseudoXOF` without checking its return status on either the initial squeeze (`:64`) or the `realloc` doubling branch (`:73–75`). Both `sig_sign` (`SIG_AlgorithmInstance.c:575–583` in Reference `UVW-128`, `:554–562` in Reference `UVW-256`, and `:531–539` in Reference `UVW-512` and all three Optimized trees) and `sig_verify` (`:617–623`, `:575–581`, and `:552–558`, respectively) feed the message into this context before `uvw_sign` and `uvw_verify` (`uvw.c:453, 502`, invoking `hash_to_vf3` at `:96–116`). Because shipped `sig_verify` discards `uvw_verify`'s boolean return value (`sign-32-1`), verification checks wrap `uvw_verify` at link time to observe the real acceptance verdict. `sig_keygen` does not call `uvw_hash_read`.

Inspecting allocation ownership along the hashing and syndrome-derivation path (`uvw_hash_update`, `uvw_hash_read`, `hash_to_vf3`, and `vf3_alloc`) shows that every candidate-owned allocation in those routines — `uvw_hash_update`'s `realloc` (`uvw.c:53`), `uvw_hash_read`'s `malloc`/`realloc` (`:63,73`), `hash_to_vf3`'s `malloc` (`:97`), and `vf3_alloc`/`vf3_init`'s unchecked `malloc` and two `calloc` calls (`fq_arithmetic/vf3.c:44–45,56`, invoked at `uvw.c:98`) — dereferences `NULL` and crashes (`SIGSEGV`) on OOM. Every silent `rc = 0` failure in this hashing path occurs inside the contest helper `auxfunc.c:pseudoXOF`, whose two allocations — `cascade_msg_ct = malloc((msg_len_bits + 7) / 8 + 4)` (`:486`, size `m_len + r_len + 4` bytes) and `K = malloc((output_len_bits + 255) / 8)` (`:493`, size `max(m_len + r_len, 65536) + 31` bytes, i.e., `65,567` bytes on short messages) — return `MEMORY_ALLOCATION_FAILED` (`-2`) without writing `ctx->xof_buf`, which `uvw_hash_read` discards. Because the silently ignored allocations sit inside `auxfunc.c`, severity is capped at Medium (matching `sign-33-13`).

In the broader audit sweep on an unmodified glibc heap (no heap poisoning, wrapping `malloc` and `uvw_verify`):
- On `UVW-128` Reference and Optimized with short messages, failing `pseudoXOF` in `sig_sign` returned `rc = 0` while `ctx->xof_buf` retained stale freed `rebuild_for_sign` heap bytes (`0` 8-byte matches against secret-key seed or nonces were observed). Unlike a poisoned-heap setup (where distinct short messages collided, `p1_eq_p2 = 1`), distinct short messages did not collide on an unmodified glibc heap (`o1_eq_o2 = 0`), and unfaulted `uvw_verify` rejected every tested faulted signature (`0/3` accepted).
- Failing `pseudoXOF` only during verification (`uvw_verify`) rejected honest signatures across all six trees (`0` accepts in both same-process and fresh verifier-only processes).
- The `realloc(131072)` doubling path at `uvw.c:73–75` was separately confirmed under `0xFF` bytes (which fail `val > 242` rejection in `hash_to_vf3` until the initial 65,536-byte buffer is exhausted).

Because `uvw.c:61` scales `ctx->xof_len` — and hence `ctx->xof_buf` and both `pseudoXOF` allocations — by `max(msg_len, 65536)`, two-sided cross-message acceptance triggers naturally with zero `malloc` wrapper under `RLIMIT_AS` on long messages. On 80 MiB distinct messages `M1` (`0x41...`) and `M2` (`0x42...`), glibc services `ctx->msg` and `ctx->xof_buf` via anonymous `mmap`, so the Linux kernel fills `ctx->xof_buf` with zeros. When `RLIMIT_AS` allows `ctx->msg` and `ctx->xof_buf` to succeed while `auxfunc.c:486`'s `malloc(80 MiB + 20)` fails (`-2`), `uvw_hash_read` silently maps the OS-zeroed buffer to the all-zero syndrome `s = 0`. In both `UVW-128` Reference (`-O2`, audit) and `UVW-128` Optimized (`-O3 -march=native -mtune=native`, default witness) with no `malloc` wrapper, an `RLIMIT_AS = 340 MiB` signer returned `rc = 0` with bit-identical `s = 0` signatures for `M1 != M2`; an unfaulted verifier rejected `M1`'s signature on an ordinary short message and an `RLIMIT_AS = 310 MiB` verifier rejected an honest signature on `M2` (one-sided negative control), yet the `310 MiB` verifier accepted (`uvw_verify = 1`) `M1`'s signature for `M2 != M1`.

Adding an `error` flag to `uvw_hash_ctx` (`uvw.h`), checking `malloc`/`realloc` and `pseudoXOF(...) != 0` in `uvw_hash_update` and `uvw_hash_read`, stopping `hash_to_vf3` and returning `false` from `uvw_verify` on error, and propagating `ctx.error` out of `sig_sign` and `sig_verify` causes both entry points to return `-1` (`uvw_verify = 0`) cleanly on short-message and `RLIMIT_AS` OOM while preserving unfaulted controls.

Fix: Track an error flag in `uvw_hash_ctx` (or return status from `uvw_hash_update` and `uvw_hash_read`), check `malloc`/`realloc` and every `pseudoXOF` return status, stop `hash_to_vf3` and reject in `uvw_verify` on error, and propagate failures as `-1` from `sig_sign` and `sig_verify` (and fix `sig_verify` to return `uvw_verify`'s result per `sign-32-1`).

### Reproducing

```sh
sh sign-32/reproduce_uvw_hash_oom.sh
```

The default witness audits `uvw.c:44–120`, `auxfunc.c:482–530`, and `SIG_AlgorithmInstance.c` across all six submitted trees, then builds unmodified and patched `Optimized_Implementation/UVW-128` (`-DUSE_API_PKC -O3 -march=native -mtune=native`, wrapping `uvw_verify` to observe the real verdict). After generating one deterministic key pair, it runs unfaulted controls on both builds, tests short-message `65,567`-byte `pseudoXOF` `K` OOM via `-Wl,--wrap=malloc` (confirming unmodified `sig_sign` returns `0` with a signature rejected by unfaulted `uvw_verify`, one-sided faulted `uvw_verify` rejects an honest signature, and the patched copy returns `-1`), and executes the zero-`malloc`-wrapper two-sided `RLIMIT_AS` test on 80 MiB `M1 != M2` (confirming `340 MiB` signer emits bit-identical `s = 0` signatures accepted by a `310 MiB` verifier on `M2 != M1`, while unfaulted, one-sided, and patched controls reject or return `-1`). It needs `gcc` and `python3` and takes about 22 seconds.

## sign-32-9: UVW leaks megabytes of unzeroed secret matrix buffers per keygen and signature in `gauss.c`, `dec_z`, and `uvw_sign`

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All six submitted UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) in gauss.c and uvw_sign; 5 of 6 trees (all except Optimized_Implementation/UVW-128) additionally leak on dec_z singular retries
Discovery: Trivial
Exploitation: Every sig_keygen leaks at least 14.96–241.39 MiB and every sig_sign leaks at least 12.71–203.34 MiB of unzeroed secret-derived F3 matrix/vector bit-planes on the heap, causing rapid memory exhaustion in long-lived signers (and tightening OOM reachability for sign-32-8); no memory disclosure channel, forgery, or key recovery is demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #476](https://github.com/ngcc-dev/ngcc-harness/issues/476)

All six submitted UVW trees (`{Reference,Optimized}_Implementation/UVW-{128,256,512}`) contain byte-identical `gauss.c` (frozen LF SHA-256 `0300330fb16efddaf3b4e3324408e7413ce432a4fa233faf094eddcc9a90a0c3`; issue `#476`'s `25790796...` is the CRLF hash of the same bytes) and share three heap-leak sites whose leaked buffers hold unzeroed secret-derived F3 bit-planes (`vf3_free` at `fq_arithmetic/vf3.c:73–77` and `mf3_free` at `fq_arithmetic/mf3.c:43–46` never zeroize memory before `free`):

1. **`gauss_jordan_elimination` (`gauss.c:52–65`)**: allocates `transform_row` and `result_row` via `vf3_alloc` (`fq_arithmetic/vf3.c:45–50,60–64`), which allocates the `vf3_e` struct plus two `calloc`'d bit-plane arrays (`r0`, `r1`), but releases them with raw `free(result_row)` (`:64`) and `free(transform_row)` (`:65`) instead of `vf3_free()`, leaking both bit-planes on every pivot row.
2. **`inverse_matrix` (`gauss.c:89–111`)**: allocates `extend = mf3_alloc(mat->n_row, mat->n_col * 2)` (`:89`) and never calls `mf3_free(extend)` on either the invertible (`:106`) or singular (`:110`) return path.
3. **`dec_z` singular retry (`uvw.c:187–193`) and unconditional `uvw_sign` leak (`uvw.c:456–504`)**: in 5 of 6 trees (`Reference_Implementation/UVW-{128,256,512}` and `Optimized_Implementation/UVW-{256,512}`, byte-identical `uvw.c` SHA-256 `a0dcfde5...`), the singular-retry branch in `dec_z` frees only `b` and leaks `ai`, `x`, `p`, and `pt` (`Optimized_Implementation/UVW-128/uvw.c:190–196` frees all four). Independently, `uvw_sign` (`uvw.c:456–504`) unconditionally leaks `s1`, `s2`, and `s1e2hyt` (`9` allocations: `1,712` / `3,312` / `6,608` B at UVW-128/256/512) in all six trees even after `gauss.c` is patched.

Because `sig_keygen` calls `mf3_is_row_full_rank` twice each on `h_x`, `h_y`, and `h_z` (`SIG_AlgorithmInstance.c:318–336` in Optimized trees, `:341–359` in Reference `UVW-128`), and `sig_sign` calls `inverse_matrix` in `dec_z` and `dec_xy` (at least once each with zero retries), exact minimum byte leaks per call are:

| Level | `sig_keygen` min leak (`gauss.c`) | `sig_sign` min leak (`gauss.c`, 0 retries) | `uvw_sign` unconditional (`s1`/`s2`/`s1e2hyt`) | Extra `dec_z` retry (5/6 trees) |
| --- | ---: | ---: | ---: | ---: |
| `UVW-128` | `15,686,400` B (`14.96` MiB) | `13,323,248` B (`12.71` MiB) | `1,712` B (`9` allocs) | `2,837,400` B (`2.71` MiB) |
| `UVW-256` | `61,281,600` B (`58.44` MiB) | `51,923,216` B (`49.52` MiB) | `3,312` B (`9` allocs) | `10,762,536` B (`10.26` MiB) |
| `UVW-512` | `253,115,840` B (`241.39` MiB) | `213,221,232` B (`203.34` MiB) | `6,608` B (`9` allocs) | `43,601,384` B (`41.58` MiB) |

Live instrumented runs on `Optimized_Implementation/UVW-128` (`-O3 -march=native -mtune=native -DUSE_API_PKC`, wrapping `malloc`/`calloc`/`realloc`/`free` and `uvw_verify`) confirmed every leak path: unit `inverse_matrix` on `1600×1600` leaked `6,402` allocs / `2,611,224` B, `3250×3250` leaked `13,002` / `10,712,024` B, singular `64×64` leaked `258` / `6,168` B, and `gauss_jordan_elimination` with `transform` on `64×64` leaked `256` / `2,048` B (all `0/0` when `gauss.c` is patched). Through the public API, unmodified `sig_keygen` leaked `25,800` allocs / `15,686,400` B (`7,737,818` non-zero bytes retained on the heap) versus `0/0` patched; unmodified `sig_sign` (`uvw_verify = 1`) leaked `32,217` allocs / `18,547,408` B (`7,571,286` non-zero bytes) versus exactly `9` allocs / `1,712` B when only `gauss.c` is patched (and `0/0` when `s1`, `s2`, and `s1e2hyt` are also freed). In a `16×32` forced-retry `dec_z` unit test with `gauss.c` patched, `Reference_Implementation/UVW-128` leaked `47` allocs / `1,480` B versus `0/0` on `Optimized_Implementation/UVW-128`. While rapid heap growth makes memory exhaustion (and OOM reachability for `sign-32-8`) much easier in long-lived signers, no memory-disclosure channel or key recovery was demonstrated, keeping severity Low. Distinct from `sign-32-1` through `sign-32-8`.

Fix: Replace `free(result_row)` and `free(transform_row)` with `vf3_free(...)` in `gauss.c:64–65`, call `mf3_free(extend)` on both return paths of `inverse_matrix` (`gauss.c:105,109`), free `ai`, `x`, `p`, and `pt` on `dec_z` singular retries in all six trees, free `s1`, `s2`, and `s1e2hyt` before `uvw_sign` returns, and explicitly wipe secret bit-planes before freeing them in `vf3_free` and `mf3_free`.

### Reproducing

```sh
sh sign-32/reproduce_gauss_heap_leaks.sh
```

The script audits `gauss.c`, `uvw.c`, `vf3.c`, and `mf3.c` across all six trees and verifies the closed-form byte totals for UVW-128/256/512, then builds unmodified, `gauss.c`-patched, and fully patched `Optimized_Implementation/UVW-128` plus a `16×32` forced-retry `dec_z` comparison against `Reference_Implementation/UVW-128`, confirming exact unit, `sig_keygen`, `sig_sign` (`uvw_verify = 1`), non-zero residue, and `0/0` patched controls.

## sign-32-10: Diagonal-permutation module `dp.c` performs secret-permutation-indexed memory accesses and hardware-division shuffles on every signature

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All six submitted UVW trees ({Reference,Optimized}_Implementation/UVW-{128,256,512}) during sig_keygen and every sig_sign call (fq_arithmetic/dp.c, plus matching Fisher-Yates shuffles in uvw.c)
Discovery: Trivial
Exploitation: Secret-permutation-indexed reads/writes and variable-time hardware div instructions execute repeatedly on every signature—including on the long-term n=9,700–39,000 secret monomial permutation sk.d (rebuild_for_sign dp_shuffle and 4,850×9,700 dp_right_product_matrix, plus uvw.c:488 dp_right_product_vector) and ephemeral dec_z/dec_xy permutations; confirmed via live Opt UVW-128 call counts, isolated Valgrind Memcheck taint (n=64, rows=8; 1,472 errors / 9 contexts vs 0 clean across GCC/Clang Ref/Opt), and objdump, with no wall-clock timing/cache measurement or key recovery demonstrated; rated Medium under the remediation-burden floor (Moderate oblivious-permutation rewrite, parallel to kem-17-5)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #507](https://github.com/ngcc-dev/ngcc-harness/issues/507)

All six submitted UVW trees (`{Reference,Optimized}_Implementation/UVW-{128,256,512}`) share byte-identical `fq_arithmetic/dp.c` (frozen LF SHA-256 `8eb46abf8651aae4...`; issue `#507`'s `7877bfa473454688...` is the CRLF hash of the same bytes). Every permutation operation in `dp.c` uses the secret permutation array `dp->p` directly as a memory index or constructs it via variable-time hardware division:

- **`dp_csprng_shuffle_size_t` (`dp.c:17–28`, invoked by `dp_shuffle` at `:86–88` under shipped `-DUSE_API_PKC`)**: computes `j = j % (len - i)` (`:23`) using hardware integer division and swaps `arr[i]` with `arr[i + j]` (`:25–26`) at secret-dependent offsets. `uvw.c:26–36` (`uvw_csprng_shuffle_partial_size_t`) and `uvw.c:155` share the same hardware-division Fisher-Yates pattern inside `dec_z` and `dec_xy`.
- **`dp_right_product_matrix` (`dp.c:113–122`)**: indexes destination column `dst_col = dp->p[i]` (`:115`) and writes every row via `mf3_setcoeff(r, row, dst_col, val)` (`:119`).
- **`dp_right_product_vector` (`dp.c:124–128`)**: writes `vf3_set_coeff(dp->p[i], y, ...)` (`:126`) at secret-indexed word and bit positions.
- **`dp_transpose_and_copy` (`dp.c:150–155`)**: writes both `dpt->d` (`:152`) and `dpt->p[dp->p[i]] = i` (`:153`) at secret-indexed positions.
- **`dp_left_product_matrix` (`dp.c:105–111`)**: reads `&m->rows[dp->p[i]]` (`:108`), though source inspection confirms it has `0` callers across all six trees.

Unlike one-shot keygen-only leaks, these secret-dependent accesses execute repeatedly on **every signature**, touching both the long-term secret monomial permutation `sk.d` (`n = 9,700`, `19,200`, or `39,000`) and ephemeral `dec_z`/`dec_xy` column permutations. Wrapping the `dp_*` entry points in a live `Optimized_Implementation/UVW-128` build (`-O3 -march=native -mtune=native -DUSE_API_PKC`, verifying `uvw_verify = 1`) confirmed that `sig_keygen` runs `dp_shuffle` and `dp_right_product_matrix` (`dp_left_product_matrix = 0`), while a single `sig_sign` executes `dp_shuffle` once on `n = 9,700` long-term `sk.d` (inside `rebuild_for_sign`), `dp_right_product_matrix` at least `3` times (including a `4,850 × 9,700` matrix product on `sk.d`), `dp_transpose_and_copy` at least `2` times, and `dp_right_product_vector` repeatedly (`15`–`75` times across separate audit runs, and varying with `dec_z`/`dec_xy` retries in live witness runs—e.g., `93`–`369` calls—including `uvw.c:488` on long-term `sk.d`).

Isolated Valgrind 3.26.0 Memcheck taint (`n = 64`, `rows = 8`, marking only `dp->p` undefined while keeping `dp->d` and input matrices/vectors defined, and calling all four `dp_*` routines including uncalled `dp_left_product_matrix`) produced `0` errors on untainted clean controls versus `1,472` errors across `9` identical contexts (`vf3_copy` via `dp_left_product_matrix`, `vf3_set_coeff`, `dp.c:153`) across all four tested builds: Reference GCC `-O2`, Reference Clang 21.1.8 `-O2`, Optimized GCC `-O3 -march=x86-64-v3`, and Optimized Clang 21.1.8 `-O3 -march=x86-64-v3`. Separate disassembly inspection of `dp_shuffle` confirmed `1` hardware `div` instruction (`div %rcx`) under GCC Reference `-O2` and shipped Optimized `-O3 -march=native -mtune=native`, and `2` hardware `div` instructions (`div %r14` / `div %r14d` with a `shr $0x20; jne` fast-path branch) under Clang 21.1.8 `-O2`/`-O3`, plus `5` hardware `div` instructions in `uvw.o` (`4` in `uvw_csprng_shuffle_partial_size_t`, `1` at `uvw.c:155`). Note that `sign-32-spec.pdf` (pp. 9–10, 19–21, 34, 36–37) claims algorithmic weight-distribution timing resistance rather than asserting constant-time `dp.c`. No wall-clock timing/cache measurement or key recovery was demonstrated; however, eliminating secret-indexed permutations across `n = 9,700–39,000` vectors and `(n − k) × n` matrices together with constant-time shuffles requires oblivious permutation networks (Beneš/Waksman) or sorting networks (`djbsort`)—a Moderate rewrite rather than a local mask—setting severity to Medium under the remediation-burden floor (parallel to `kem-17-5`). Distinct from `sign-32-1` through `sign-32-9`.

Fix: Replace `dp_shuffle` and `uvw_csprng_shuffle_partial_size_t` with a constant-time oblivious shuffle (such as key-tagged `djbsort` without hardware division), and replace secret-indexed reads/writes in `dp_right_product_matrix`, `dp_right_product_vector`, `dp_transpose_and_copy`, and `dp_left_product_matrix` with oblivious Beneš/Waksman permutation networks or oblivious sorting passes.

### Reproducing

```sh
sh sign-32/reproduce_dp_perm_sidechannel.sh
```

The standalone witness audits `fq_arithmetic/dp.c` and `uvw.c` across all six trees (confirming byte-identity and `0` callers of `dp_left_product_matrix`), runs one live call-count wrapped `Optimized_Implementation/UVW-128` `sig_keygen` + `sig_sign` (`uvw_verify = 1`, asserting `shuf == 1`, `rpm >= 3`, `tr >= 2`, `rpv >= 3`, `lpm == 0`, and `n = 9,700` `sk.d` usage; exact retry-dependent counts vary across runs), runs isolated `n = 64, rows = 8` Valgrind Memcheck taint (`dp->p` only; `0` clean vs `1,472` errors / `9` contexts across Reference `-O2` and Optimized `-O3 -march=x86-64-v3` under `$CC`, plus native host `clang` when available), and checks `objdump` hardware `div` counts in `dp_shuffle` (`>= 1` `$CC`, `>= 2` `clang` when available) and `uvw_opt_gcc.o` (`>= 5` total). The `15`–`75` `dp_right_product_vector` retry range and the per-instruction (`div %rcx`, Clang `div %r14`/`div %r14d` with `shr $0x20; jne`) / per-function `uvw.o` (`4 + 1`) disassembly details were established in separate audit runs.

## sign-32-11: `gauss_jordan_elimination` and `inverse_matrix` branch on secret pivots, row swaps, zero columns, and row normalization in keygen and signing

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All six submitted UVW trees (`{Reference,Optimized}_Implementation/UVW-{128,256,512}`, byte-identical `gauss.c` and `fq_arithmetic/mf3.c`, plus `row_reduce_to_identity` in `SIG_AlgorithmInstance.c`) during `sig_keygen` and every `sig_sign` call
Discovery: Trivial
Exploitation: Variable-trip pivot scans, all-zero column skips, conditional row swaps, conditional row scaling (plus scalar-dependent branches inside `vf3_vector_scalarmul` under Clang `-O2`/`-O3`), and early-exit `mf3_is_identity_loose` checks execute on secret `F_3` trapdoor matrices during `sig_keygen` and `sig_sign`: `dec_z` inverts `3,250 / 6,433 / 13,066` square matrices, `dec_xy` inverts `1,600 / 3,167 / 6,434` square matrices (each inversion doubles the augmented column count), and keygen reduces `H_1` of size `4,850 / 9,600 / 19,500` square; no wall-clock timing/cache measurement or key recovery is demonstrated; rated Medium under the remediation-burden floor
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior gauss_jordan_elimination and row_reduce_to_identity triage in sign-32/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for the issue report, with NGCC source audit across six trees and representative compiled-code/reduced-size Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #604](https://github.com/ngcc-dev/ngcc-harness/issues/604)

All six submitted UVW trees (`{Reference,Optimized}_Implementation/UVW-{128,256,512}`) share byte-identical `gauss.c` (LF SHA-256 prefix `0300330fb16efdda`) and `fq_arithmetic/mf3.c` (`de22b9ee742217f8`). This is in direct tension with the specification's explicit claims of “a complete statistical decoupling of the signature generation time from the private key structure” (`sign-32-spec.pdf` §1.3, p. 10) and “a complete statistical decoupling of signature timing from secret information” (`sign-32-spec.pdf` §2.3.2, p. 21). Across both `sig_keygen` and `sig_sign`, bit-sliced matrix reduction and inversion execute overt secret-dependent control flow:

1. **`gauss_jordan_elimination` (`gauss.c:4–77`).** For each column, the routine scans for the first nonzero entry via `for (size_t i = pivot[0]; i < mat->n_row; i++) if (mf3_coeff(*result, i, pivot[1])) { nonzero_index_in_col = i; break; }` (`:18–23`), skips all-zero columns via `if (nonzero_index_in_col == SIZE_MAX) { pivot[1]++; continue; }` (`:31–34`), swaps row pointers only when `if (pivot[0] != nonzero_index_in_col)` (`:37–40`), and normalizes the pivot row only when `if (mf3_coeff(*result, pivot[0], pivot[1]) != 1)` (`:42–46`, distinguishing pivot value `1` vs `2` in `F_3^*`). While `gauss.c:53–63` calls `vf3_vector_scalarmul` unconditionally for `i != pivot[0]`, Clang 21.1.8 (`-O2` and `-O3`) lowers `vf3_vector_scalarmul` itself into a scalar-dependent branch on `scalar ∈ {0, 1, 2}`.
2. **Signing-path `inverse_matrix` (`gauss.c:81–112`, called from `dec_z` and `dec_xy` in `uvw.c`).** On every signature, `dec_z` forms a random column subset of secret `h_z` and inverts square matrices of size `3,250 / 6,433 / 13,066` on UVW-128/-256/-512; `dec_xy` similarly inverts `1,600 / 3,167 / 6,434` square matrices. `inverse_matrix` invokes `gauss_jordan_elimination` on the augmented matrix `[mat | I]`, doubling the column count to `6,500 / 12,866 / 26,132` and `3,200 / 6,334 / 12,868`, respectively, and tests invertibility via `mf3_is_identity_loose(result)` (`gauss.c:98`), which early-returns at the first non-identity column while `dec_z` / `dec_xy` retry until invertible.
3. **Key-generation `mf3_is_row_full_rank` and `row_reduce_to_identity` (`SIG_AlgorithmInstance.c:145–182, 341–359` in Reference; `:133–170, 318–336` in Optimized).** `sig_keygen` invokes `mf3_is_row_full_rank` -> `gauss_jordan_elimination` on secret rectangular `h_x` and `h_y` (`1,600 / 3,167 / 6,434 × 4,850 / 9,600 / 19,500`) and `h_z` (`3,250 / 6,433 / 13,066 × 4,850 / 9,600 / 19,500`), and runs `row_reduce_to_identity` on secret square `H_1` (`4,850 / 9,600 / 19,500`), repeating the same first-nonzero pivot break, conditional row swap, conditional pivot scaling, and an explicit `if (!scalar) continue;` zero-factor skip (`:169` Ref / `:157` Opt).

Disassembly (`objdump -d` on `gauss.o`) confirms `41` conditional jumps under GCC 15.2.0 (`-O2` and `-O3`) and `39` / `41` under Clang 21.1.8 (`-O2` / `-O3`). Under Valgrind 3.26.0 Memcheck (tainting only the `r0`/`r1` bit-planes of the `F_3` matrices while keeping dimensions public), untainted controls report `0` errors on all builds, whereas signing-path `inverse_matrix` on a `64 × 64` invertible `F_3` matrix reports `5,216` errors under Reference GCC `-O2` and Optimized GCC `-O3 -march=x86-64-v3` (`gauss_jordan_elimination`, `inverse_matrix`, `mf3_is_identity_loose`) and `13,280` / `9,248` errors under Reference Clang `-O2` / Optimized Clang `-O3` (adding `vf3_vector_scalarmul`), and keygen-path `gauss_jordan_elimination` on a `32 × 64` `F_3` matrix reports `581` (GCC `-O2`) and `1,573` (Clang `-O2`) errors.

Eliminating secret-dependent pivoting, pointer swaps, normalization, scalar branches, and early-exit identity checks across the rectangular secret matrices and augmented inversions described above—up to `19,500 × 19,500` for `H_1` and `13,066 × 26,132` for a `dec_z` inversion on UVW-512—requires constant-time full-scan masked Gauss–Jordan elimination (unconditionally scanning all candidate rows with bit-plane word masks on every column and accumulating rank/identity indicators branchlessly). No key recovery was shown, so this remains Medium under the remediation-burden floor rather than an automatic Critical filing (sibling of `sign-32-10` and `kem-38-15`, and distinct from `sign-32-9`'s heap memory leaks in `gauss.c`).

Fix: Replace `gauss_jordan_elimination`, `inverse_matrix`, `mf3_is_identity_loose`, and `row_reduce_to_identity` across all six trees with constant-time masked bit-sliced `F_3` Gauss–Jordan elimination that scans all rows unconditionally using word-wide bit-plane masks (`r0`/`r1`) without early `break`/`continue`, pointer swaps, or `scalar`/`pivot` branches, and protect `vf3_vector_scalarmul` masks with a compiler value barrier so Clang cannot branch on `scalar`.

### Reproducing

```sh
sh sign-32/reproduce_gauss_jordan_sidechannel.sh
```

The standalone shell witness verifies byte-identity of `gauss.c` and `fq_arithmetic/mf3.c` across all six Reference and Optimized UVW trees, parses and asserts every level's `(n,k,k1,k2)` parameters and derived matrix dimensions, checks conditional-jump counts in `gauss.o` under GCC and host x86-64 Clang (`-O2`, `-O3`), and runs reduced-size Valgrind Memcheck models on signing-path `inverse_matrix` (`64 × 64`, `clean=0` vs `5,216` GCC and `13,280`/`9,248` Clang across Reference `-O2` and Optimized `-O3`) and keygen-path `gauss_jordan_elimination` (`32 × 64`, `clean=0` vs `581` GCC / `1,573` Clang). It does not run full-size matrices or demonstrate key recovery, and takes about 4 seconds.
