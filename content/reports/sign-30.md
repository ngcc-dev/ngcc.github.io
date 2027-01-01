<!-- synchronized report: sign-30/report.md -->
Candidate: TRINE
Family: Trilinear-form group-action signature
Archive: [TRINE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/TRINE.zip) (SHA-256: `4b22f54b07509833b08d32402ffe06d7566e4c87622f9931079e791c80f4765d`)

## sign-30-1: The normal build deterministically exposes every signing key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Normal SHA3 reference build, all six parameter sets; ICCS/KAT build excluded
Discovery: Trivial
Exploitation: One local key generation reproduces the victim's signing key and enables forgery
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-30
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/QENJSR2GEVLS5BF54E2JGKCOGDNL5ANN/)

The submitted normal build compiles every parameter set with `-DUSE_SHA3` and links `randombytes.c` (`Makefile:33–46,53–67`). Its global AES-CTR DRBG state is zero-initialized, `randombytes.h` exposes no initialization function, and no normal-build caller invokes `randombytes_init`. Key generation immediately obtains the complete secret seed from this state (`trine.c:178–213`). The separate ICCS/KAT path uses `randombytes_iccs.c` and is not affected.

Every fresh normal-build process therefore generates the same public and secret key. An attacker can locally repeat key generation and sign an arbitrary fresh message under the victim's public key. The source pattern is identical across the six normal reference builds, so this is a complete EUF-CMA break rather than only reduced key entropy.

### Reproducing

```sh
python3 sign-30/reproduce_unseeded_forgery.py
```

The witness compiles the archived TRINE-128-ShortSig normal sources. Independent victim and attacker processes produce identical complete key pairs; the attacker secret signs a fresh message accepted under the victim public key. Explicitly distinct DRBG seeds give distinct keys as a control.

## sign-30-2: The specified 128-bit round seeds permit collision-accumulation forgeries

Severity: Critical
Status: Confirmed
Layer: Design
Affected: TRINE-128 Balanced and TRINE-128 ShortSig specification; submitted C implementation is salted and excluded
Discovery: Non-trivial
Exploitation: At most 2^64−1 ordinary signatures and about 2^94.25 or 2^96.99 attacker cycles, below the 128-bit target; full-size execution was not run
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-10-04
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/2VDYFLE2UZG5ASUDLWANL5OTSRWTOTQ7/)

The [pinned analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/6ebb3b4ab00c68d8e72b1c08ba839ed7056dc166/TRINE) validates the following result.

The direct specification uses unsalted 128-bit per-round seeds (Algorithms 6–8, physical pp. 13–14; parameter tables, p. 15). Birthday collisions at a fixed round therefore make two ordinary signatures share the same decoded round object. Their different opened labels expose equivalences that can be accumulated: one edge suffices for Balanced, while ShortSig uses a connected label graph. The recovered equivalences yield a valid witness and a fresh-message forgery.

At `2^64−1` signing queries, exact ideal-model tables give roughly 50% success with total attacker costs of `2^94.25` cycles for Balanced and `2^96.99` for ShortSig, below the 128-bit claim. The artifact validates the resource model, executes reduced-seed forgeries through the specification-aligned verifier, and confirms at full entropy that the specified signature layout works. The submitted source adds a 256-bit signature salt and is not affected, but its signatures are 32 bytes longer than the specified format.

### Reproducing

```sh
sh sign-30/reproduce_seed_collision.sh
```

## sign-30-3: SHAKE256 capacity limits TRINE-512 transcript collision security

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: TRINE-512 Balanced and ShortSig normal SHA3 reference builds; ICCS builds use a different hash backend
Discovery: Moderate
Exploitation: One signing query and approximately 2^256 SHAKE256 evaluations; the full exponential search was not run
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-06

The normal build selects `USE_SHA3` (`Makefile:34`). Its transcript hash is incremental SHAKE256 (`hashkdf.c:255–313`). Signing absorbs the message into a fresh transcript before any round commitments (`trine.c:358–379`); verification reconstructs and absorbs those same commitments after the supplied message (`trine.c:576–615`). No message length or salt is absorbed before the message in this path.

SHAKE256 has a 512-bit capacity. For two controlled, equal-length messages, a birthday search over one rate block finds post-permutation states with the same capacity in about `2^256` work. A second controlled block cancels the rate-state difference, leaving identical complete states before the common commitment suffix and padding. The attacker obtains one signature on either message; verification recomputes the same transcript digest for the other and accepts the unchanged signature. The two-block messages fit the submitted message interface. This construction is an analytic, below-512-bit EUF-CMA attack that does not require guessing or resetting the signer's randomness.

### Reproducing

```sh
python3 sign-30/certify_shake_capacity.py
```

The certificate checks the normal build flag, message-first transcript order, and SHAKE256 backend in both 512-bit variants. It verifies the structural preconditions, not an infeasible `2^256` collision search.

## sign-30-4: TRINE-512's invariant-attack estimate falls about 5.5 bits below target

Severity: Critical
Status: Lead
Layer: Design
Affected: TRINE-512 Balanced and ShortSig parameter selection
Discovery: Moderate
Exploitation: Conditional estimate of about 2^506.5 bit operations against the 512-bit target; no full-size equivalence recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-12

The specification estimates the corank-one invariant attack as `O(q^((n−2)/2) n^4 (log q)^2)` (§5.3, physical pp. 19–20; §6.2, p. 22), using the faster point-sampling heuristic from [Narayanan, Qiao and Tang](https://eprint.iacr.org/2024/368). It explicitly selects `q` using this estimate. With TRINE-512's `n=81` and `q=4093`, the stated factor is `q^39.5`, not `q^40`. Counting the printed polynomial factors gives about `2^506.5` bit operations, roughly 5.5 bits below the 512-bit target. The 128- and 256-bit table entries agree with the same calculation to rounding precision; replacing `39.5` by `40` nearly reproduces the 512-bit entry.

This is a conditional below-target lead, not a demonstrated attack. The faster corank-one sampling is heuristic, its distribution has not been established, and the `O` notation hides a constant of about 45 or more that could erase the margin. No full-size equivalence recovery or calibrated cost has been demonstrated.

### Reproducing

```sh
python3 sign-30/reproduce_invariant_estimate.py
```

The certificate checks both submitted 512-bit parameter headers and recomputes all three rows. It does not execute the exponential search.

## sign-30-5: Scalar multiples of the response vectors verify

Severity: Medium
Status: Confirmed
Layer: Design
Affected: TRINE specification; all six profiles share the source path (reference and optimized `trine.c` and `canonical.c` are byte-identical); runtime-confirmed on TRINE-128-ShortSig, TRINE-128-Balanced and TRINE-256-ShortSig
Discovery: Trivial
Exploitation: Each of the K response vectors can be replaced by any of its q − 1 nonzero multiples and the signature still verifies for the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

A TRINE response `d_i` represents a corank-one *projective* point. The canonical form `CF(ϕ, d_i)` that verification recomputes is constructed to be invariant under replacing `d_i` by a nonzero scalar multiple (§2.4, pp. 6–8; Algorithm 7, p. 13). The signature, however, transmits the vectors `d_i ∈ F_q^n` themselves (the first `TRINE_K · TRINE_n` 12-bit elements), and neither the specification nor `crypto_sign_verify` fixes a canonical representative (`trine.c:493–650`, `canonical.c:340–362`). Replacing any response vector `d_i` by `λ·d_i` for `λ ∈ F_q^*` therefore leaves every recomputed canonical form, the transcript hash and the verdict unchanged.

On TRINE-128-ShortSig, multiplying all 36 response vectors by the distinct scalars 2 to 37 changed 1,181 of 1,652 signature bytes, and the signature still verified. Negating a single vector also verified. Adding 1 to one coordinate, scaling only the first half of one vector, and changing the message were all rejected. The same results held on TRINE-128-Balanced (K = 52) and TRINE-256-ShortSig (K = 76). Every verification was the first library call in its own fresh process.

Each signature thus has `(q − 1)^K` encodings, for example `4092^36 ≈ 2^432` at TRINE-128-ShortSig. TRINE claims EUF-CMA (§5.2, p. 16), and these aliases give no signature on a new message, so the finding is Medium. Because the scale freedom is in the specified response encoding rather than in a parser, it is a design issue. Normalizing each response (for example, scaling so its first nonzero coordinate is 1) before encoding, and rejecting non-normalized responses, would remove it.

### Reproducing

```sh
python3 sign-30/reproduce_response_scaling.py
NGCC_LONG=1 python3 sign-30/reproduce_response_scaling.py
```

The default run checks TRINE-128-ShortSig in about 20 seconds. `NGCC_LONG=1` adds TRINE-128-Balanced and TRINE-256-ShortSig, which takes about 5 minutes. The script does not run the 512-bit profiles.

## sign-30-6: The specification does not define the seed-compressed signature that the submitted code produces

Severity: Low
Status: Confirmed
Layer: Design
Affected: All six TRINE parameter sets; the specification against the reference and optimized implementations
Discovery: Trivial
Exploitation: An implementation written from the specification cannot produce or verify the submitted signatures; no forgery or key recovery
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-30_TRINE)

Section 3.4 (physical p. 13) says that a round with challenge `b_i = X` can send a λ-bit seed in place of the vector `a_i`. Section 3.5 (physical p. 14) states that the signature consists of `K` corank-one points, `r − K` seeds of length λ and a 2λ-bit challenge, with `SigSize = (r − K + 2)·λ + K·n·⌈log q⌉` bits. Tables 1 and 2 (physical p. 15) list 3124, 11648 and 46437 bytes for the Balanced sets and 1620, 5904 and 23544 bytes for the ShortSig sets.

The algorithms do not define that format. Algorithm 6 returns `S = (cha, d_0, …, d_{r−1})` and Algorithm 7 takes every `d_i ∈ F_q^n` (physical p. 13). `Corank1Cal` samples its vector uniformly and has no seed input (Algorithm 1, physical p. 9), and no function maps a seed to `a_i`. Algorithm 7 also uses `b_i` on line 2 before `ParseHash(cha)` assigns it on line 5; parsing first is the obvious reading.

The submitted code fills the gap with its own construction. Each round vector is drawn from an XOF over a domain string, a salt, the round seed and the round index (`trine.c:44–66,138–160`). The signature is laid out as responses, base seeds, digest and a 2λ-bit salt (`params.h:173–174,181–188`). Its sizes are 3156, 11712, 46565, 1652, 5968 and 23672 bytes (`params.h:31,49,67,85,103,121`), 2λ bits more than the tables. The word "salt" does not occur in the specification.

The signature format and the seed expansion are thus defined only by the source. No security consequence is claimed.

### Reproducing

```sh
d="sign-30/Implementations/Reference_Implementation/TRINE-128-ShortSig"
sed -n '173,188p' "$d/params.h"; sed -n '44,66p' "$d/trine.c"
```

This is a source witness.

## sign-30-7: `pmod_mat_rref_core_vartime`, `rnd_inv_matrix`, and `corank1_cal_vartime` execute secret-dependent pivoting, swaps, zero-skips, and rejection loops in keygen and signing

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: All 12 TRINE Reference and byte-identical Optimized trees (`{Reference,Optimized}_Implementation/TRINE-{128,256,512}-{ShortSig,balanced}`) across both normal SHA3 and ICCS builds
Discovery: Trivial
Exploitation: Variable-time pivot searches, conditional row swaps, zero-factor skips, field-zero branches, and invertibility/corank-1 rejection loops execute on long-term secret `n × n` matrices `A, B, C` (`n ∈ {22, 40, 81}`) during `sig_keygen` and on both re-expanded `A_i^{-1}` and unopened per-round commitment vectors `round_a` during `sig_sign`; no physical timing/cache measurement or key recovery is demonstrated; rated Medium under the remediation-burden floor
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi> (with AI assistance) for the prior *_vartime elimination and rejection-loop triage in sign-30/constant_time.md; Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University for the 12-tree compiled-code and Valgrind reproduction
Date: 2027-01-01
Original source: [GitHub issue #592](https://github.com/ngcc-dev/ngcc-harness/issues/592)

Across all 12 submitted TRINE trees (`{Reference,Optimized}_Implementation/TRINE-{128,256,512}-{ShortSig,balanced}`), each `Optimized_Implementation` tree is file-for-file byte-identical to its `Reference_Implementation` tree, and all 12 trees share identical `matrixelim.c` (SHA-256 prefix `7c49911226066379`), `util.c`, `corank1.c`, `canonical.c`, `trine_expand.c`, `trine.c`, and `field.c` (differing only in `#define PARAMS` in `params.h`). `sign-30-spec.pdf` makes no constant-time claim, and the authors explicitly named the linear-algebra and commitment stack `*_vartime`. Both key generation and signing rely throughout on secret-dependent control flow over `GF(4093)`:

1. **Variable-time Gaussian elimination core (`matrixelim.c:33–88`).** `pmod_mat_rref_core_vartime` scans `for (int r = pivot_row; r < n; r++) if (A[r * n + col] != 0) { pivot = r; break; }` (`:45–53`), skips rank-deficient columns via `if (pivot < 0) continue;` (`:55–56`), short-circuits `swap_rows` when `if (r1 == r2) return;` (`:12–13`), and skips zero row multipliers via `if (factor == 0) continue;` (`:73–74`).
2. **Long-term secret matrix sampling & re-expansion in `sig_keygen` and `sig_sign` (`trine.c:218–230, 414–421`, `trine_expand.c:159–216`, `util.c:103–138`).** `crypto_sign_keypair` samples `3 · TRINE_X` invertible `n × n` matrices `A_i, B_i, C_i` (`3` matrices in `balanced` where `X = 1`; `12` in `ShortSig` where `X = 4`; `n ∈ {22, 40, 81}`) via `trine_expand_secret_matrix_pair_vartime` -> `rnd_inv_matrix` -> `pmod_mat_is_invertible_vartime` -> `pmod_mat_rref_core_vartime`. Because `sk` stores only the `secret_seed`, every `crypto_sign` (`sig_sign`) call re-expands and explicitly inverts `A_{challenge}` via `pmod_mat_inv_vartime` -> `pmod_mat_rref_core_vartime` for each distinct non-base challenge index (`challenge < TRINE_X`) across the `TRINE_K` non-base rounds (`K ∈ {36, 76, 149}` in `ShortSig`; `{52, 104, 211}` in `balanced`).
3. **Unopened per-round commitments in `sig_sign` (`trine.c:373–379`, `corank1.c:20–54`, `canonical.c:153–362`, `field.c:47–90`).** Across all `TRINE_r` rounds (`r ∈ {61, 116, 232}` in `ShortSig`; `{138, 271, 534}` in `balanced`), `trine_derive_round_commitment_vartime` invokes `corank1_cal_vartime` (looping until `pmod_mat_rank_vartime(phi_u, n) == n - 1`) and `canonical_form_vartime` (`canonical_build_uvw_vartime` + `canonical_diagonal_normalize_vartime` -> `pmod_mat_rref_core_vartime` and `GF_batch_inv` / `GF_inv_checked`, which branch on zero checks `if (a == 0)` / `if (in[i] == 0)` at `field.c:49, 65, 72` before `a^{TRINE_q - 2}`). For all `TRINE_K` non-base challenge rounds, `round_seed` is **never opened** in the signature; instead `response = A_{challenge}^{-1} · round_a` is published (`trine.c:426`), so leaking `round_a` alongside public `response` directly yields linear equations in the long-term secret matrix `A_{challenge}`.

Disassembly (`objdump -d` on `TRINE-128-ShortSig` ICCS objects) confirms `84` / `176` conditional jumps in `matrixelim.o` and `19` / `13` in `field.o` under GCC 15.2.0 `-O2` / `-O3` (`73` / `73` and `15` / `9` under Clang 21.1.8 `-O2` / `-O3`). Under Valgrind 3.26.0 Memcheck (`TRINE-128-ShortSig`, `-O3`), untainted controls report `0` errors on both paths, whereas tainting `secret_seed` in `trine_expand_secret_matrix_pair_vartime` reports `1,452` errors (GCC and Clang `-O3`), and tainting an unopened `round_seed` across `corank1_cal_vartime` + `canonical_form_vartime` reports `466,876` (GCC `-O3`) and `467,684` (Clang `-O3`) errors across `matrixelim.c`, `corank1.c`, `util.c`, `canonical.c`, and `field.c`.

Note on issue #592's remediation remark: `pmod_mat_syst_ct` (`matrixmod.c:217`) is uncalled leftover MEDS code (referenced only by dead `util.c:solve`) whose `pmod_mat_row_echelon_ct` helper still early-returns `-1` when a column lacks a pivot rather than advancing columns for general rank, corank-1 kernel extraction, or canonical-form normalization. Replacing variable-time `n × n` (`n ∈ {22, 40, 81}`) `GF(4093)` RREF, matrix inversion, rank/kernel extraction, and `GF_batch_inv` across keygen and all `r` signing rounds in all 12 trees requires full `O(n^3)` masked matrix sweeps with no existing constant-time Optimized path, placing this finding at Medium under the remediation-burden floor (matching `sign-32-11` and `kem-38-15`).

Fix: Replace `pmod_mat_rref_core_vartime`, `pmod_mat_rank_vartime`, `pmod_mat_is_invertible_vartime`, `pmod_mat_inv_vartime`, `canonical_build_uvw_vartime`, and `GF_inv_checked` / `GF_batch_inv` across all 12 trees with constant-time masked `O(n^3)` `GF(4093)` Gaussian elimination (scanning all candidate pivot rows and all elimination rows with arithmetic masks) and branchless `a^{4091}` / masked zero indicators, and bound or mask rejection sampling so per-draw timing does not leak accepted matrix or `round_a` structure.

### Reproducing

```sh
sh sign-30/reproduce_rref_inv_matrix_sidechannel.sh
```

The standalone shell witness verifies file-for-file byte-identity between `Reference_Implementation` and `Optimized_Implementation` and identical core `.c` sources across all 12 TRINE trees (plus `0` live callers of `pmod_mat_syst_ct`), checks conditional-jump counts in `matrixelim.o` and `field.o` under GCC and host x86-64 Clang (`-O2`, `-O3`), and runs Valgrind Memcheck on `TRINE-128-ShortSig` `trine_expand_secret_matrix_pair_vartime` (`clean=0`, `taint=1,452` GCC/Clang `-O3`) and the unopened round-commitment path `corank1_cal_vartime` + `canonical_form_vartime` (`clean=0`, `taint=466,876` GCC / `467,684` Clang `-O3`). It takes about 4 seconds.
