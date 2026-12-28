<!-- synchronized report: sign-23/report.md -->
Candidate: Shuttle
Family: Lattice (Module-LWE/Module-SIS)
Archive: [shuttle.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/shuttle.zip) (SHA-256: `09253fd33c2215098177991db3375cb94e4e4a73a65b019783edabefa5bd8a62`)

## sign-23-1: Reversed transition leaks Shuttle's signing key

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Shuttle-128, -256, and -512 NGCC specification and reference implementations
Discovery: Non-trivial
Exploitation: Equivalent-key recovery and accepted fresh-message forgeries from 175,000/275,000/300,000 valid signatures in independent 128/256/512 tests
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-25
Original source: [Feussner's pqc-forum post and attached analysis](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/5ao-Ebsa_Ow/m/zwYJk_Q-BAAJ)
Follow-up source: [Shuttle team's 2026-10-12 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/6QGKAFIAP7LBTXJKXAQA4S6DTJPXJPUG/); [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §7](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

Figure 1, Eq. (8), and §4.1.1 define `p_v(y)` as the probability of returning `y−v`, but Algorithm 22 sets its flag on the corresponding interval event and returns `y+flag·v`. All three reference `irs.c` files implement that same sign (`irs.c:382–399`). Reversing the intended transition leaves a secret-dependent covariance in valid responses. The constant first component of Shuttle's signing secret supplies a public anchor for estimating the other secret components. An independent driver recovered an equivalent key using only ordinary signatures and the public key, then produced an accepted fresh-message forgery at every level. The original analysis also reports a corrected-sign control; that control has not been independently rerun. The authors' separate [ePrint 2026/1991](https://eprint.iacr.org/2026/1991) uses the matching `y−v` branch, so this finding concerns the NGCC submission.

### Proposed fixes

The team confirms that the submitted Algorithm 22 and reference code reversed the intended transition and reports changing the final update to `y−flag·v` in revised materials. In its 2026-12-23 revision summary, it additionally reports an updated branch (`NGCC_SUF`, commit `07a0b96`) with an internal covariance test of the corrected iterative rejection sampler. These revisions are recorded without evaluating them.

### Reproducing

```sh
make -C sign-23 exploit
tools/reproduce.sh sign-23
```

The [independent driver](https://github.com/ngcc-dev/ngcc-harness/blob/dc66c6cb3c06e75bdea0048e21fa4e13c63f00af/security/shuttle_covariance_recovery.c) parses verified signatures, accumulates challenge-conditioned covariance, checks recovered secret coefficients through the public-key relation and key-generation bounds, and signs a fresh message with the resulting equivalent key. It splits ordinary signing queries over eight independent processes by default; no original secret data enters the estimator or public completion. The [original post](https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/5ao-Ebsa_Ow/m/zwYJk_Q-BAAJ) describes the same mechanism.

## sign-23-2: Shuttle's ICCS build uses the external DRBG as an XOF

Severity: Low
Status: Confirmed
Layer: Design
Affected: SHUTTLE-128, -256 and -512 ICCS reference builds; the SHAKE build is not affected
Discovery: Trivial
Exploitation: Signer and verifier depend on the particular external RBG stream; the frozen ICCS build is internally consistent
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-03
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

In the ICCS path, `xof256_init` resets an external `DRNG_ctx` from protocol input and `xof256_squeeze` reads its output (`symmetric.c:73–86`). Shuttle uses this wrapper for public expansion, commitments, challenges and signing/verification transcripts (`sign.c:319,423,702,714`; `polyvec.c:109–135`). The exact ICCS DRBG stream is consequently part of signature interoperability.

The specification makes this choice itself: under the default NGCC mode its unified XOF "collapses onto a single SM3 Hash-DRBG" supplied by the API, and the squeeze schedule is pinned to that DRBG's generate calls (physical p. 109). The reliance on the external RBG's determinism is therefore in the design, not only in the code. The alternate SHAKE path supplies a defined XOF and is outside this finding. The ICCS mode should likewise use a scheme-defined XOF rather than reset an external RBG.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team reports replacing the external DRBG wrapper with a scheme-defined XOF having no error path in branch `NGCC_SUF` (commit `07a0b96`), while stating in its same-day `sign-23-3` PKC Forum reply that default NGCC mode continues to use the interim SM3 Hash-DRBG until NGCC selects a standard hash/XOF. These statements are recorded without evaluating commit `07a0b96`.

### Reproducing

```sh
python3 security/rbg_protocol_dependency.py --report-id sign-23-2
```

## sign-23-3: A λ-bit masking seed exposes Shuttle signing keys below every claimed level

Severity: Critical
Status: Probable
Layer: Design
Affected: SHUTTLE-128, -256 and -512 specifications and the Reference, Optimized and Additional implementations. The collision route is within the query budget for SHUTTLE-128 only; the multi-target route is below target at all three levels
Discovery: Moderate
Exploitation: Exact `s1` recovery, public key completion and an accepted fresh-message forgery from publicly detected seed collisions and from a multi-target seed enumeration, both in a reduced-width (20- and 24-bit) seed build of the submitted SHUTTLE-128 code; for SHUTTLE-256 and -512 the multi-target search costs about 2^192 and 2^448 seed trials after 2^64 signatures, shown on those trees at 16 bits. No full-width search was run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; SHUTTLE-256 and -512 multi-target extension by Xifeng Jin (CertiK), with AI assistance
Date: 2026-10-17
Follow-up source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/X2BARL4ZPJCZUHYWUIELNTNA52YPLBRR/); [Shuttle team's 2026-12-23 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AHKFBRPSRXTXZMHZIY3DWAGUNSRQQFGY/)

Algorithm 2 line 10 (physical p. 17) derives the masking seed as `seed_y ← ExpandSigningSeeds(K || rnd || µ || IntegerToBytes(κ, 4), λ/8)`, which is 128 bits for SHUTTLE-128. All three SHUTTLE-128 trees squeeze `SEEDBYTES = LAMBDA/8 = 16` bytes (`params.h:125`, `polyvec.c:116–137`). `seed_y` alone determines the mask `y = SampleY(seed_y)` (`sign.c:461–468`) and the whole rejection-sampling coin stream `0x09 || seed_y` (`sign.c:516–526`). The rejection sampler adds `±s̃ · X^j` for each `j` in the challenge support (`irs.c:301–399`), so every transmitted response component is exactly `z_i = y′_i + s_i · e`, where `y′ = CompressY(y)`, `e` is a ±1 polynomial on the challenge support and `s_0 = 1`. The specification sizes the transcript hashes at 2λ bits for up to `2^{λ/2}` signing queries (p. 13) and allows `q_s < 2^80` signing queries (p. 70), but leaves the masking seed at λ bits.

Two public routes recover the key. In the first, two accepted signatures on different messages share `seed_y`. Then `d_0 = z_0 − z′_0 = e − e′` and `d_i = z_i − z′_i = s_i · d_0` hold exactly in `Z[X]/(X^n+1)`, so `s_1 = d_i · d_0^{-1} mod q` from a single pair. The error term `e′ = b − a_gen − A_gen · s_1` then follows from the public key, which gives an equivalent signing key. Such pairs are found by sorting the verifier's recomputed commitment `EncodeCom(w_h, w_0′)` (`sign.c:764`), because equal `y` gives equal `w`. In the second route, the function `T(pk, seed) = EncodeCom(w_h, w_0)` is computed from the public key and a candidate seed alone. It equals the verifier's commitment for the signature made with that seed, so each guess is tested against all Q signatures with one table lookup. After about `2^128/Q` guesses one seed is found, and `z_1 − y′_1 = (c′, s_1 · c′)` gives `s_1` exactly from that one signature.

Among Q signatures there are about `Q²/2^129` seed collisions, and a conservative 0.91 of them are usable, because `d_0` must be invertible mod q. This gives about 0.37 attack success at the mandatory `2^64` signatures per key, 50% success at about `2^64.30` signatures and about `2^30.9` usable pairs at the `2^80` signing-query budget. The commitment sort costs about `2^64` time and memory. The multi-target route has the same scale: with `2^64` signatures it needs about `2^64` seed guesses. The result is equivalent-key recovery and universal forgery against SHUTTLE-128 below its 128-bit EUF-CMA target. Deterministic signing (`rnd = 0`) is affected in the same way, because both routes act on the seed output.

The experiments change only the width of `seed_y`. With 20 bits kept, 4,096 ordinary signatures gave 9 public commitment matches, and all 9 completed keys whose `s1` equalled the oracle key. A fresh-message signature made with the equivalent key was accepted by the unmodified verifier. Enumerating the 20-bit seed space against 256 signatures hit a signature after 2,623 guesses (about 4,096 expected) and recovered the exact `s1`, which also completed and forged. At the shipped 128-bit width, the true seed of each signature, regenerated with `K`, hits its own table entry, a seed with one bit changed misses every entry, and `s1` is recovered exactly. The shipped-width build gives no commitment match on the same key and DRBG stream, a non-matching pair fails completion, and the changed-message controls reject. The `2^64`-scale searches were not run, so the status is Probable.

Extended on 2026-11-15, following Xifeng Jin's forum post: the multi-target route also puts SHUTTLE-256 and SHUTTLE-512 below their levels. The seed is λ bits at every level (`SEEDBYTES = LAMBDA/8`, 32 and 64 bytes), and one evaluation of `T(pk, seed)` tests a guess against every collected signature. With Q distinct seeds the search needs about `2^λ/Q` evaluations: `2^192` and `2^448` after the mandatory `2^64` signatures, and about `2^176` and `2^432` near the `2^80` cap, against 256- and 512-bit targets. The table holds Q commitments. These are analytic bounds for infeasible searches. The collision route stays out of reach at these levels, because it needs about `2^(λ/2)` signatures. On the archived SHUTTLE-256 and SHUTTLE-512 reference trees with a 16-bit seed, enumeration against 256 signatures hit a signature after 819 and 64 guesses, recovered the exact `s1` and produced an accepted fresh-message forgery. At the shipped 256- and 512-bit widths the true seed of each signature hits its table entry and a seed with one bit changed misses.

### Proposed fixes

Jin's post reports that the team's revised branch at commit `5169f62` still squeezes λ/8 bytes for `seed_y` and that the same route applies there. We checked only that `ref/params.h` and `ref/polyvec.c` at that commit keep `SEEDBYTES = LAMBDA/8`.

In its 2026-12-23 PKC Forum response, the Shuttle team confirms both the collision and multi-target routes and reports a proposed fix in branch `NGCC_SUF` (commit `07a0b96`) widening both `seed_y` and the Round-1 λ-bit KeyGen seed ξ (Algorithm 1, physical p. 15; `params.h:125`) to 2λ bits. The team also notes that default NGCC mode's interim 440-bit SM3 Hash-DRBG state still caps SHUTTLE-512 enumeration at about `2^440/Q_S` (while SHAKE256 mode does not). Neither revised commit is evaluated here.

### Reproducing

```sh
sh sign-23/reproduce_seed_collision.sh
NGCC_LONG=1 sh sign-23/reproduce_seed_collision.sh
```

The script copies the SHUTTLE-128 reference tree to a temporary directory, inserts the seed truncation directly after `seed_y` is squeezed, and builds a 20-bit and an unmodified variant. It runs the collision route on 4,096 signatures, the multi-target enumeration on 256 signatures and the full-width table identity, with the full-width, non-matching-pair, flipped-seed and changed-message controls (about 30 seconds). `NGCC_LONG=1` uses 24 bits and 16,384 signatures. It then builds the SHUTTLE-256 and SHUTTLE-512 reference trees with the same patch and runs the multi-target enumeration at 16 bits on 256 signatures, and the table identity at their shipped widths.

## sign-23-4: The signature API ignores declared key lengths and over-reads short keys

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SHUTTLE-128, -256 and -512; reference, AVX2 optimized and AVX-512 additional implementations
Discovery: Trivial
Exploitation: A caller-supplied public or secret key shorter than its declared length is read out of bounds; no disclosure shown
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; secret-key extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/RJJWZ7MBZCXXDMQMUOIUWNPNPA7ENHB7/)
Follow-up source: [GitHub issue #238](https://github.com/ngcc-dev/ngcc-harness/issues/238); [Shuttle team's 2026-12-23 PKC Forum response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/WL7VH7KJVMOIJU4ZRQURKIHIXP6M64UJ/)

`sig_verify` discards `pk_len_bytes`, and `unpack_pk` (`packing.c:154`) reads the fixed-size public key. Each of the nine trees, built with its own Makefile flags and AddressSanitizer, reads past a valid public key held in a heap buffer one byte short and declared at that length; the full-length buffer verifies cleanly. Callers that pass complete keys are unaffected.

Extended on 2026-12-12: `sig_sign` casts `sk_len_bytes` to `void` as well (`SIG_AlgorithmInstance.c:130–131`, all nine trees). `crypto_sign_signature_rnd` unpacks the fixed `CRYPTO_SECRETKEYBYTES` layout (`sign.c:389`), ending with the e′ polynomials (`packing.c:281`). In all nine trees, a secret key one byte short, in a heap buffer of exactly the declared length, is read past its end at `packing.c:281` from `sig_sign`; full-length keys sign and verify cleanly. The secret key is the key owner's own input.

### Proposed fixes

In its 2026-12-23 PKC Forum response, the Shuttle team confirms the missing length checks and reports adding upfront key-length and `NULL` checks across all nine implementations together with revised §2.4.3 and Algorithms 11, 13, and 33 in branch `NGCC_SUF` (commit `07a0b96`). This revision is recorded without evaluation.

### Reproducing

```sh
sh sign-23/reproduce_short_pk.sh
```

It also checks a one-byte-short secret key; it builds all nine trees and takes about 65 seconds.

## sign-23-5: With Clang, the ApproxLog row scan branches on the secret segment index during signing

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: SHUTTLE-128, -256 and -512 reference and optimized implementations built with Clang and the Makefile flags; the AVX-512 Additional trees compile the same sequence (not run); GCC builds are not affected
Discovery: Moderate
Exploitation: A local branch-trace observer learns 2 bits of each transition uniform's mantissa, once per nonzero challenge coefficient (42, 58 or 115 per signing attempt); no key recovery or forgery demonstrated
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-06
Original source: [GitHub issue #121](https://github.com/ngcc-dev/ngcc-harness/issues/121)
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

Signing seeds the iterative rejection sampler from `seedY` (`sign.c:521–526`) and decodes one 18-byte block per nonzero challenge coefficient (`irs.c:443–450`). `sampler_u_decode` takes the segment index `j` from the top 2 bits of the 57-bit mantissa (`sampler_u.c:123–129`) and evaluates ApproxLog on it (`:157`). The row fetch reads all four table rows through a `volatile` pointer and ORs each under `shuttle_log_eqmask(j, sel)` (`approx_log.h:186–204`, `approx_log_poly.h:42–47`), whose comment says the flag is "never [consumed] by a conditional jump". The specification lists per-signature randomness as secret, states that the scan reveals no address (physical p. 35) and that no control flow depends on secrets (p. 95), and audits Clang builds (Table 14, p. 98).

Clang 21.1.8 compiles the masked scan into one compare and conditional jump per segment: `cmpq $0x1`, `$0x2`, `$0x3` against `j`, each followed by `jne`, in the reference builds at `-O2`, and the same sequence inlined into `sign_internal` in the optimized builds at `-O3 … -flto`. With the secret key marked undefined during signing, Valgrind's memcheck reports these jumps in all six x86 builds and none in the GCC builds; all signatures verify. In an isolated benchmark of `sampler_u_decode`, Clang code took 1–2 cycles longer for `j = 3` than for `j = 0`; this was not measured through `sig_sign`.

Fix: read the mask through a `volatile` local at `approx_log.h:196`, as the issue proposes, and likewise in the `_x2` twin.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team reports replacing secret selects with branch-free selects guarded by compiler value barriers, adding a Valgrind taint gate across the Reference and AVX2 trees under `gcc` and `clang`, and adding a static disassembly branch check in branch `NGCC_SUF` (commit `07a0b96`). This revision is recorded without evaluation.

### Reproducing

```sh
sh sign-23/reproduce_approxlog_branch.sh
```

The script checks the cited lines in the nine trees and builds reference and optimized SHUTTLE-256 with the Makefile flags under Clang and GCC. It requires memcheck reports in `shuttle_log_fetch_row_ct` reached from `sampler_u_decode` for Clang only, verifying signatures, and a clean Clang copy with the `volatile` mask. It takes about 22 seconds; `NGCC_LONG=1` covers all six x86 trees in about 60 seconds.

## sign-23-6: A failed DRBG allocation in the XOF wrapper exposes the signing key and lets forgeries verify

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: SHUTTLE-128, -256 and -512 ICCS builds, reference and AVX2 optimized (run), AVX-512 additional (same `symmetric.c`, by source); the fixed key pair occurs at SHUTTLE-256 only
Discovery: Moderate
Exploitation: If one fixed-size DRBG allocation fails, SHUTTLE-256 key generation returns a key pair anyone can reproduce, a signature reveals s1 to anyone, or a verifier accepts a keyless signature; no way to force the failure is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

In the ICCS build `xof256_init` casts the status of `init_random_number` to `void` (`symmetric.c:77`). `SM3_DRNG_Instantiate` zeroes the context and returns if its `seed_material` allocation fails (`drng.c:243–249`), so the next squeeze outputs one public constant, whatever the input. Three calls matter:
- **Key generation.** `expand_seeds` (`polyvec.c:99–111`, `sign.c:246`): at SHUTTLE-256 the constant candidate passes the norm window (`:300`), so the key pair is fixed, although Algorithm 1 derives it from the seed ξ (physical p. 15). The other levels retry.
- **Signing.** `expand_signing_seeds` (`polyvec.c:116–137`, `sign.c:461`) makes `seed_y`, which fixes the mask and the rejection-sampling coins (`sign.c:468, 521–523`), the constant.
- **Verification.** The recomputed challenge seed (`sign.c:766–768`) becomes the constant, leaving only the norm bound (`:778–779`; Algorithm 3, physical p. 18).

Failing only that allocation (55, 165 or 1089 bytes at SHUTTLE-256) made four key generations return one key pair; a message signed with the attacker's own faulted key generation verified under the victim's key. All faulted signatures verified. From the public key and one of them, s1 was solved whenever the challenge term was invertible (39, 39 and 40 of 40 per level), and the completed key signed fresh messages. A signature with the constant challenge seed, `z1 = 0` and zero hints verified for 8 of 8 fresh messages under the failure and never otherwise. The AVX2 trees behave the same. Their own DRBG port also drops its status (`symmetric_avx2.c:119`, `drng_avx2.c:87–89`), but failing it in SampleY exposed only `s_1` and `s_2`.

Every full-key result needs a failure of a fixed-size buffer in the contest `drng.c`, so the entry is Medium although the key is long-term.

Fix: Propagate the DRBG statuses and fail key generation, signing and verification on error.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team reports replacing the external DRBG-based XOF wrapper with an error-free, scheme-defined XOF in branch `NGCC_SUF` (commit `07a0b96`). This revision is recorded without evaluation.

### Reproducing

```sh
sh sign-23/reproduce_drbg_alloc_failure.sh
```

The witness fails only the `seed_material` allocation of the first matching instantiation, at the three reference levels and optimized SHUTTLE-256 (`NGCC_LONG=1`: all levels). Unfaulted calls are the controls. It takes about 13 seconds.

## sign-23-7: SampleY branches on each candidate's acceptance, and the rejection counts depend on the mask's signs

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: SHUTTLE-128, -256 and -512; reference and AVX2 optimized (GCC and Clang), AVX-512 additional by source
Discovery: Moderate
Exploitation: A local branch- or cache-trace observer learns how many candidates were rejected before each mask coefficient, about 1.5·10^-6 bits on its sign; no key recovery or forgery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-06
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

SampleY draws each mask coefficient by rejection from candidates `256x + y` (`polyvec.c:495–624`). `gauss_finalize` computes `keep = accept ∧ ¬(cand = 0 ∧ sgn)` without branches (`sampler.c:272–283`), but its caller branches on `keep` and stores to `dst[coefcnt++]` (`polyvec.c:574–577`, `:610–616`); the optimized trees do the same (`polyvec.c:1006–1007`, `:1078–1079`; AVX-512 `:994`, `:1066`). The specification treats sampler acceptance values derived from `seed_y` as secret and claims that no control flow or address depends on secrets, allowing only the rejection count, which it argues is independent of the emitted value (physical p. 95).

That independence fails here. `sgn` is the sign bit of the output being drawn and is reused for every retry, so a zero candidate is rejected only when the output will be negative. From the RCDT table and `approx_exp`, a candidate is kept with probability 0.890274 when `sgn = 0` and 8.6·10^-4 less when `sgn = 1`. The rejection count before each coefficient carries about 1.5·10^-6 bits on its sign (4.7·10^-3 bits per SampleY call at SHUTTLE-256).

With only the master seed K marked undefined during signing, Valgrind's memcheck reports the branch in reference and optimized SHUTTLE-256 under GCC 15 and Clang 21 with the Makefile flags; all signatures verify. A replica of the chunk sampler built from the tree's own functions reproduced `sample_y` exactly. Over 8,000 draws a rejection preceded 11.046% of negative outputs and 10.976% of the others (z = 5.5); even and odd indices did not differ (z = 0.5). No timing was measured, and no way to turn these biases into a key is known.

Fix: Draw the zero-fold bit per candidate rather than per output, so the count is independent of the mask; a branch-free compaction would also hide the pattern.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team notes its 2026-10-12 zero-fold change and reports branch-free output signs in vectorized SampleY together with a Valgrind taint gate in branch `NGCC_SUF` (commit `07a0b96`). These revisions are recorded without evaluation.

### Reproducing

```sh
sh sign-23/reproduce_gauss_accept_branch.sh
```

The script checks the cited lines in the nine trees, runs memcheck with only K undefined on reference and optimized SHUTTLE-256 under GCC and Clang, and runs the replica trace with the even/odd null control. It takes about 40 seconds.

## sign-23-8: Signing and verification refuse every message longer than 8 KiB

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SHUTTLE-128, -256 and -512; reference (run), AVX2 optimized and AVX-512 additional implementations (identical `sign.c`)
Discovery: Trivial
Exploitation: Messages longer than 8192 bytes cannot be signed, and the verifier rejects their signatures from an implementation that follows the specification; nothing is truncated and no forgery follows
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-12
Original source: [GitHub issue #237](https://github.com/ngcc-dev/ngcc-harness/issues/237)
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

The specification computes µ ← Hmsg(tr ∥ M) for an arbitrary-length message M ∈ {0,1}* and notes that µ may be precomputed for large or streamed messages (§2.3.3, physical pp. 12–13). The call requires every signature key pair to handle messages of up to 2^63 bits. All nine trees share one `sign.c`, which stages `0x06 ∥ tr ∥ M` in a stack buffer of `1 + CHALLENGESEEDBYTES + MU_STAGE_CAP` bytes for a one-shot XOF absorb, with `MU_STAGE_CAP` = 8192 (`sign.c:360`). `sign_internal` and `crypto_sign_verify` return −4 for any longer message (`:418–419`, `:707–710`); the comment above the constant places streaming absorb out of scope (`:356–359`).

At all three levels the reference signer, built with its Makefile flags, signed and verified 0- and 8192-byte messages and returned −4 for 8193 and 65,536 bytes. The same sources with only the cap raised to 2^17 compute Hmsg as specified. They signed both lengths and verified the signatures, which the submitted verifier rejected with −4. The limit fails closed on both sides: nothing is truncated or aliased, and no forgery follows.

Fix: Absorb `0x06 ∥ tr` and then M incrementally through the XOF interface in both functions, and remove the staging buffer and its cap.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team confirms the 8192-byte message cap and reports arbitrary-length `Sign` and `Verify` in branch `NGCC_SUF` (commit `07a0b96`). This revision is recorded without evaluation.

### Reproducing

```sh
sh sign-23/reproduce_message_cap.sh
```

The witness checks that the nine `sign.c` copies are identical and builds the three reference sets and a raised-cap copy outside the tree. It requires the refusals, the raised-cap round trips and the submitted verifier's −4, and takes about 6 seconds.

## sign-23-9: Section 4's concrete security bounds omit Q_S and B factors, evaluate reprogramming at α = 2λ − 2, and leave the Rényi log-approximation term unfinished

Severity: High
Status: Proof gap
Layer: Design
Affected: SHUTTLE-128, -256 and -512 Round-1 specification Section 4 (§4.1.4, §4.2.2, §4.2.3; Theorems 3, 4 and 5)
Discovery: Moderate
Exploitation: Proof gap only; at Q_S = 2^80 the stated Q_S·β^B and ROM reprogramming terms miss 2^-λ at all three levels (and even at Q_S = 2^64), while the SHUTTLE-128 QROM reprogramming term reaches 0.29 (0.43 combined across Theorems 4 and 5); no concrete forgery or parameter change follows
Credit: Shuttle team (Long_Chen, PKC Forum disclosure); independent Round-1 verification and concrete bound evaluation by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-24
Original source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

Section 4 of the submitted Round-1 specification (`sign-23-spec.pdf`, where physical and printed page numbers coincide) leaves three concrete accounting shortfalls in its UF-CMA / sUF-CMA reduction bounds at the NGCC `Q_S = 2^80` signing-query evaluation budget:

1. **Omitted `Q_S` in restart-cap selection `B` (§4.2.2, p. 76; Theorems 4–5, pp. 81–83).** §4.2.2 (p. 76) chooses `B = 5 / 9 / 18` for SHUTTLE-128, -256, and -512 solely from `β^B < 2^{-λ}` with `β = 2^{-30}` (`β^B = 2^{-150} / 2^{-270} / 2^{-540}`), omitting the `Q_S` factor that multiplies `β^B` in Theorem 4 (p. 81; proof Eq. (9), p. 82) and Theorem 5 (p. 83). At `Q_S = 2^{80}`, `Q_S·β^B = 2^{-70} / 2^{-190} / 2^{-460}`, missing `2^{-λ}` by `58 / 66 / 52` bits; even at the operational per-key minimum `Q_S = 2^{64}`, `Q_S·β^B = 2^{-86} / 2^{-206} / 2^{-476}` (missing `2^{-λ}` by `42 / 50 / 36` bits). Keeping `Q_S·β^B < 2^{-λ}` at `Q_S = 2^{80}` requires `B ≥ 7 / 12 / 20` (`B ≥ 7 / 11 / 20` at `Q_S = 2^{64}`).
2. **Reprogramming terms evaluated at the stated min-entropy `α = 2λ − 2` (§4.2.3, pp. 87–88; Theorems 3–5, pp. 77, 81, 83).** §4.2.3 (pp. 87–88) bounds `α = H_∞(w_h, w_0)` solely via the `n`-bit low-bit marginal `H_∞(w_0) > n − 2 = 2λ − 2` (`254 / 510 / 1022` bits) and explicitly states this is "the value `α` used in Theorems 3–5" (p. 88). Evaluated with that stated `α` and `B = 5 / 9 / 18`:
   - In the classical ROM (`2^{-α}·B·Q_S·(B·Q_S + Q_H + 1)` per theorem at `Q_H = 2^λ`), each theorem's reprogramming term is `2^{-43.68} / 2^{-170.83} / 2^{-425.83}` at `Q_S = 2^{80}` (missing `2^{-λ}` by `84.32 / 85.17 / 86.17` bits) and `2^{-59.68} / 2^{-186.83} / 2^{-441.83}` even at `Q_S = 2^{64}` (missing by `68.32 / 69.17 / 70.17` bits).
   - In the QROM (`2^{-α/2}·3 B Q_S·√(B Q_S + Q_H + 1)` in Theorems 3–4, plus Theorem 5's half-weighted term giving `1.5×` combined, evaluated at `Q_S = 2^{80}` and the NGCC quantum targets `Q_H = 2^{λ_q}` with `λ_q = 80 / 128 / 256`), SHUTTLE-128 reaches `2^{-1.80}` (`0.2870`, about `0.29`) in Theorem 4 alone and `2^{-1.22}` (`0.4306`, about `0.43`) combined across Theorems 4 and 5 (crossing `1` at `Q_H = 2^{84.77}` for `Q_S = 2^{80}`, or at `Q_S = Q_H = 2^{80.81}`, and rising to `0.4640` single / `0.6961` combined if `B` is raised to `7`; even at `Q_S = 2^{64}` the single term is `2^{-19.09}`). SHUTTLE-256 reaches `2^{-106.25}` (`2^{-105.66}` combined, missing `2^{-128}`), while SHUTTLE-512 stays below target at `2^{-297.25}`.
3. **Rényi prefactor `∏_{k=1}^6 M_k^{B Q_S e_k}` and incomplete §4.1.4 (§4.1.4, pp. 70–74; Theorems 3–4, pp. 77, 81; §4.2.3, pp. 88–90).** §4.1.4 (p. 70) budgets `R_{2λ}(D_out ∥ D_tar) ≤ 1 + 2^{-82}` for `q_s < 2^{80}` without the `B` factor appearing in Theorems 3–4's `B Q_S e_k` exponent (pp. 77, 79, 81), hardcodes Rényi order `α = 2λ = 512` ("For `λ ≤ 256`", pp. 70, 72–74) even for SHUTTLE-512 (`2λ = 1024`, doubling the p. 72 table's `R_{2λ} − 1` from `2^{-83.74}` to `2^{-82.74}`, and `2^{-82.56}` under Table 10's exact `r / B_k = 825 / 292.76` through Lemmas 3 and 5), and leaves the logarithm-approximation step `M_5` explicitly unfinished (`"(to be completed)"`, p. 74; allocated without evaluation on p. 90). With `B = 5 / 9 / 18` at `Q_S = 2^{80}`, `M_1..M_3` at the §4.2.3 orders `(2λ+1, 2λ−1, 2λ)` already inflate `∏_{k=1}^3 M_k^{B Q_S e_k}` by `2^{0.44} / 2^{2.61} / 2^{8.18}` using the p. 71 tabulated `δ_τ^{int}` (`2^{0.44} / 2^{2.62} / 2^{8.19}` without `e_k`, and `2^{0.44} / 2^{2.66} / 2^{8.69}` from Table 10's exact `r / B_k`; rising to `2^{0.61} / 2^{3.48} / 2^{9.09}` or `2^{0.62} / 2^{3.54} / 2^{9.66}` exact at `B = 7 / 12 / 20`, and `2^{4.03} / 2^{7.28} / 2^{14.58}` under §4.2.3's headline caps `1+2^{-82}`, `1+2^{-84}`, `1+2^{-82}`), before `M_4`, unfinished `M_5`, and the `e_6` exponent loss (`(1 − e_6)λ = 2.97 / 2.99 / 2.99` bits).

Because `B` is purely a proof parameter (the submitted signer is unbounded) and the full commitment `(w_h, w_0)` has substantially higher min-entropy than `w_0` alone, these are concrete proof-accounting gaps in Section 4 within the `2^{80}` evaluation budget rather than a forgery or parameter break. Under `security/REPORT_CLASSIFICATION.md`, the finding is classified as `High / Proof gap`.

Fix: Re-derive the §4 concrete bounds at `Q_S = 2^{80}` with `B ≥ 7 / 12 / 20`, a tighter min-entropy bound on `(w_h, w_0)`, the true Rényi order `2λ = 1024` for SHUTTLE-512, per-query Rényi accounting, and a completed concrete `M_5` bound.

### Proposed fixes

In its 2026-12-23 revision summary, the Shuttle team states that the revised `Shuttle_Specification.pdf` in branch `NGCC_SUF` (commit `07a0b96`, Appendix A item 9) re-derives the §4 bounds at `Q_S = 2^{80}` with `B = 8 / 12 / 21`, a stopped-sequence per-query Rényi lemma, and new min-entropy, derived-coin, and collapsed-tail lemmas without changing the scheme parameters. This revision is recorded without evaluation.

### Reproducing

```sh
python3 -B sign-23/reproduce_sec4_proof_bounds.py
```

The script verifies the cited Round-1 passages in `sign-23/sign-23-spec.pdf` (pp. 51, 70–74, 76–77, 81–83, and 88–90) via `pdftotext` and evaluates all `Q_S·β^B`, ROM/QROM reprogramming, and Rényi `M_1..M_3` bounds above at `Q_S = 2^{80}` and `Q_S = 2^{64}`. It needs `pdftotext` and runs in under a second.

## sign-23-10: Optimized and Additional N-way DRBG helpers branch on carry propagation over secret seed_y-derived state

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: SHUTTLE-128, -256 and -512 Optimized (AVX2, `-DUSE_AVX2_XOF_NWAY`) and Additional (AVX-512, `-DUSE_AVX512_XOF_NWAY`) implementations in default NGCC SM3 Hash-DRBG mode (run on Optimized SHUTTLE-256; verified by source and object-code disassembly on Additional SHUTTLE-256); Reference builds do not compile `IRS_NWAY_BULK` and instead hit contest `drng.c:182`; non-default `SHA3_MODE` is not affected
Discovery: Moderate
Exploitation: Local branch-trace observer learns byte-carry propagation events on secret `seed_y`-derived Hash-DRBG state `V+i` across `SampleY` (`drng_avx2.c:50`, ~2,474–2,476 hits/signature) and `reject_sample` (`irs.c:132`, ~32–33 hits/signature); no timing measurement or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #510](https://github.com/ngcc-dev/ngcc-harness/issues/510)
Follow-up source: [Shuttle team's 2026-12-23 revision summary](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/MOKMS6LOZQQ56XNWD5ZN7TBWJHBBITBN/)

Contrary to the note in issue #510 that Makefiles are absent from the archived submission, all nine submitted Shuttle trees ship self-contained `Makefile`s: all three Optimized `Makefile`s explicitly pass `-O3 -march=x86-64 -mavx2 -mtune=native -flto ... -DUSE_AVX2_XOF_NWAY` and link `drng_avx2.c`, and all three Additional `Makefile`s explicitly pass `-O3 ... -mavx512f ... -flto ... -DUSE_AVX512_XOF_NWAY` and link `drng_avx512.c` (whereas the three Reference `Makefile`s pass `-O2` without those flags).

In default NGCC SM3 Hash-DRBG mode (`!defined(SHA3_MODE)`), the six Optimized and Additional trees share a byte-identical `irs.c` (SHA-256 `ee0f8dc0d638...`, distinct from the three byte-identical Reference copies `a8c0fb9ce11b...`). Under `IRS_NWAY_BULK`, `irs_bulk_fill_nway` (`irs.c:156–217`) forms per-block counter inputs `V+i` from the secret `seed_y`-seeded `DRNG_ctx->V` by calling `irs_inc_bn(data[i], SEEDLEN)` (`:174`), where `irs_inc_bn` (`:128–135`) exits early on the first non-wrapping byte (`if (bn[len - 1]) break;` at `:132–133`). The second call `irs_inc_bn(drng->reseed_counter, SEEDLEN)` (`:216`) increments `reseed_counter` inside `DRNG_ctx` (`drng.h:22–27`): `irs.h:97–104` classifies the whole IRS context as secret, and the `0` Valgrind hits at `irs.c:216` simply reflect that only `seed_y` (or master `K`) was tainted in those tests rather than establishing `reseed_counter` as public. Likewise, Shuttle's candidate-owned N-way DRBG ports `drng_avx2.c` (byte-identical across all three Optimized trees, `6715d91a26a2...`; `inc_Big_Number` at `:46–53`, early-exit branch at `:50–51`, called on secret `data[k]` at `:180`) and `drng_avx512.c` (byte-identical across all three Additional trees, `12bd68fa92ad...`; `inc_Big_Number` at `:44–51`, branch at `:48–49`, called at `:171`) implement the same short-circuiting carry loop for `SampleY`. Because Shuttle bypasses contest `drng.c` by operating directly on `DRNG_ctx->V` in `irs.c` and shipping `drng_avx{2,512}.c`, these candidate-owned branches persist even if contest `api/drng.c` is replaced (in separate audit runs, Reference `-O2` hit contest `drng.c:182` 55 times per signature).

This directly contradicts `sign-23-spec.pdf` §4.4.1 (physical pp. 95–100, including Table 14's dynamic patched-Valgrind claim over the `ref` and `avx2` backends) and `irs.h:97–106`, which classify `seed_y` and the entire IRS context as secret and state that "Every other branch on the IRS path is forbidden".

Building Optimized `SHUTTLE-256` with its exact shipped `Makefile` flags (`-O3 ... -flto ... -DUSE_AVX2_XOF_NWAY`) and running Valgrind memcheck confirmed:
- **Isolated `reject_sample` (tainting only `seed_y`; clean control `0` errors):** GCC 15.2.0 reports `34` conditional-jump errors in the witness (`33–34` across multi-seed audit runs; `3` contexts, all at `irs.c:132`, `0` at untainted `irs.c:216`, depending on `seed_y` carry lengths); Clang 21.1.8 reports hits at `irs.c:132` (`33` in the witness, alongside `sign-23-5` `approx_log` contexts; `240` total in the witness, `239–240` across audit seeds).
- **Full `sig_sign` (tainting only master secret `K` at offset `SEEDBYTES + EM*POLYPK_PACKEDBYTES`; clean control `0` errors, all signatures verify):** GCC 15.2.0 reports `2,474` hits at `drng_avx2.c:50` (`SampleY`) and `33` hits at `irs.c:132` (`reject_sample`) in the witness (`2,474–2,476` and `24,574–24,593` total across multi-seed audit runs, including `sign-23-7` and contest `drng.c:182`; `0` at untainted `irs.c:216`); Clang 21.1.8 reports `2,474` hits at `drng_avx2.c:50` and `32` hits at `irs.c:132` in the witness (`2,474–2,476` and `23,242–23,274` total across audit runs, including `sign-23-5`, `sign-23-7`, and `drng.c:182`).
- **Additional AVX-512 `SHUTTLE-256`:** `objdump -d -l` on object files built with the shipped AVX-512 `Makefile` flags confirms conditional jump instructions (`vpcmpneqb`/`kortestd`/`jne` and `addb`/`jne`, `6` conditional jumps at `irs.c:132` and `9` at `drng_avx512.c:48`).
- **Isolated `reject_sample` controls (`irs.c` only):** Replacing `irs_inc_bn` with a branchless full-width ripple-carry loop eliminates all Valgrind errors on isolated `reject_sample` under GCC `-O3 -flto` (`0` errors) with byte-identical output, and building isolated `reject_sample` with non-default `-DSHA3_MODE` likewise reports `0` errors; both controls exercise isolated `reject_sample` (`irs.c`) only, not `drng_avx2.c:50` or `drng_avx512.c:48`.

This finding is distinct from `sign-23-5` (Clang `ApproxLog` row scan) and `sign-23-7` (`SampleY` accept branch). No timing measurement or key recovery was performed.

Fix: Replace `irs_inc_bn` (`irs.c:128–135`) and `inc_Big_Number` (`drng_avx2.c:46–53`, `drng_avx512.c:44–51`) with branchless full-width ripple-carry increments over all `SEEDLEN` bytes (or replace the DRBG-based XOF with a constant-time scheme-defined XOF).

### Proposed fixes

In its 2026-12-23 revision summary (branch `NGCC_SUF`, commit `07a0b96`), the Shuttle team proposes replacing the external DRBG-based XOF with a scheme-defined XOF. This revision is recorded without evaluating it.

### Reproducing

```sh
sh sign-23/reproduce_nway_drbg_carry_branch.sh
```

The script verifies all nine `Makefile`s and source hashes, inspects Additional AVX-512 `SHUTTLE-256` disassembly at `irs.c:132` and `drng_avx512.c:48`, builds Optimized `SHUTTLE-256` with its exact shipped `Makefile` flags under GCC (and x86 Clang when available), and runs Valgrind memcheck on isolated `reject_sample` (clean, tainted, and isolated `irs.c`-only branchless-patch and `-DSHA3_MODE` controls—neither exercises `drng_avx2.c:50` or `drng_avx512.c:48`) and full `sig_sign` (clean and `K`-tainted, verifying signatures). It requires AVX2/BMI2, `gcc`, `objdump`, `valgrind`, and `valgrind/memcheck.h`, and runs in about 13 seconds.
