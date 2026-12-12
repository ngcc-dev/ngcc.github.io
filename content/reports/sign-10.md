<!-- synchronized report: sign-10/report.md -->
Candidate: Facto-DSA
Family: Multivariate (cubic factorisation)
Archive: [Facto-DSA.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Facto-DSA.zip) (SHA-256: `b3de38fcc2d92ce83290d17cb250dde61f95d3326a49ada36fad3c578f2fc509`)

## sign-10-1: The hidden zero subspace has an unpriced algebraic recovery path

Severity: High
Status: Lead
Layer: Design
Affected: Facto-DSA-128, -256, and -512 security estimates
Discovery: Non-trivial
Exploitation: Full-size costs are extrapolated; approximately 2^55, 2^96, and 2^185 under the observed solving-degree model
Credit: Kris Kwiatkowski <contact@amongbytes.com>
Date: 2026-09-22
Original source: [ngcc-harness PR #3](https://github.com/ngcc-dev/ngcc-harness/pull/3)

The specification prices recovery of one nonzero vector in `K2 = ker(L2)` as an unstructured `q^n` search. But `K2` is an `n`-dimensional linear subspace contained in the zero locus of the public homogeneous cubic map. A random `(n+1)`-dimensional linear subspace of the `2n`-dimensional ambient space must meet `K2` nontrivially. Restricting the public map to it therefore gives `m` cubic equations in `n` affine variables with a guaranteed rational solution, which can be attacked algebraically rather than by guessing ambient points.

The submitted `build_public_key()` directly constructs `Q(L1*z)+R(L2*z)`, multiplies it by `Y=L2*z`, and applies the public output map `T`, confirming that the source has the structure used by the attack. The supplied specification-derived implementation reproduces the submitted parameter sizes and signing behavior, and confirms at full dimensions that `K2` has dimension `n` and the public map vanishes on it. Public-key-only reduced experiments recover the exact secret `K2` for `n=5,6,7`; the `n=7` instance reached solving degree 8 and completed in about 349 seconds in this review. Reduced `s=1` experiments then recover the coordinate separation, hidden quadratic space, symmetriser, and an equivalent triangular central map.

If solving degree remains `n+1`, the specification's own cubic-linear-algebra model gives `3*log2(binomial(2n+1,n+1))`, or approximately 55.3, 96.2, and 184.9 bits. This is not yet a confirmed submitted-size break: the degree pattern is extrapolated, Facto-DSA-128 has the less-overdetermined `s=6` shape, no full-size solve was run, and the final rational-normal-curve/GRS container identification needed for a working forgery was not implemented. The result nevertheless invalidates treating `q^n` search as the only structural recovery model and warrants a new full-scale algebraic analysis.

### Reproducing

The specification-derived attack code was submitted in [ngcc-harness PR #3](https://github.com/ngcc-dev/ngcc-harness/pull/3).

```sh
make -C sign-10/cryptanalysis
make -C sign-10/cryptanalysis test

# Optional larger reduced instance; about six minutes on the audit host.
sign-10/cryptanalysis/build/attack1 7 12 1 12
```

## sign-10-2: The public key yields a universal signing trapdoor

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Standard Facto-DSA-128 parameter set
Discovery: Non-trivial
Exploitation: Seconds to recover an equivalent trapdoor, then below one second per message in the submitted experiments
Credit: MingLLuo (GitHub @MingLLuo), with AI assistance disclosed by the submitter
Date: 2026-09-22
Original source: [GitHub issue #5](https://github.com/ngcc-dev/ngcc-harness/issues/5)

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §3](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

Facto-DSA's public cubic map has a derivative space of dimension 165 inside the 210-dimensional space of quadratic forms. The 45 missing dimensions expose the hidden `X/Y` variable separation by linear algebra. In the recovered coordinates, another linear solve removes the mixed block and reveals the `n`-dimensional quadratic space; rank-one points recover a certified flag in which that space is triangular.

For Facto-DSA-128, slicing only the `Y` variables then reduces public inversion from 13 cubics in 20 variables to `f=m-n=3` equations of degree at most 10 in three variables. Solving this system, applying the signer's rescaling, and inverting the recovered triangular map gives an equivalent signing trapdoor using only the public key. It does not recover the submitter's original secret basis and needs no signing oracle.

An independent run against the pinned public key that the attack repository identifies as the first official 128-bit KAT key produced a 40-byte signature in 6.4 seconds with 58 MiB peak resident memory. The unmodified submitted `sig_verify` returned 0 for that signature and -1 after flipping one signature bit. This checkout omits the original KAT text, so the local reproducer validates the artifact hash and submitted verifier but cannot independently establish that public key's KAT provenance. The flag search is randomized and has exponential worst-case cost; the submitter reports 4--76 seconds over runs. The official 256- and 512-bit sets are not broken by this route because their reduced systems retain 15 and 30 variables respectively.

### Reproducing

The local target downloads hash-pinned artifacts from attack commit `bd9d4ce38ed2b78daf57093556ef2e866bbc2264`, then checks the forgery and negative control with this repository's submitted verifier:

```sh
make -C sign-10 reproduce-forgery
```

For the complete public-key recovery and fresh forgery, use the [pinned attack library](https://github.com/MingLLuo/facto_dsa_ngcc_round1/tree/bd9d4ce38ed2b78daf57093556ef2e866bbc2264): run `scripts/check_environment.py`, then `scripts/run_acceptance.py --source kat`. It requires NumPy, FLINT, msolve 0.10.1 or later, and a C compiler.

## sign-10-3: Unsalted hash targets permit below-level signature transfers

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Facto-DSA-128, -256 and -512 (specification and all nine submitted trees)
Discovery: Trivial
Exploitation: About 2^96.23, 2^248.23 and 2^488.22 target evaluations at 50% success to find two messages whose targets agree up to a scalar, followed by one signing query and a rescaled signature on the fresh message
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; extension to proportional targets and Facto-DSA-256 by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-06
Follow-up source: [GitHub issue #186](https://github.com/ngcc-dev/ngcc-harness/issues/186)

Algorithms 10 and 11 hash `pkh || M` to the same unsalted vector `h` in `F_q^m`. The parameter table sets `q=65519` and `m=13,32,62`, giving target spaces of about 208, 512 and 992 bits. At 50% success, a collision between distinct messages under a fixed public key costs about `sqrt(2 ln 2)·q^(m/2)`: 2^104.23 for Facto-DSA-128 and 2^496.22 for Facto-DSA-512, below their 128- and 512-bit classical claims. Ask the signer for one of the colliding messages; its signature also verifies for the other, since verification has no later message-dependent input. Equal targets alone cost 2^256.23 at the 256-bit set, which is not below its target.

The submitted Facto-DSA reference verifier follows this construction (`SIG_AlgorithmInstance.c:2065–2081`). The cost is an analytic birthday bound against the specified target space, not a completed full-size collision search. It persists with an ideal replacement for the contest `pseudoXOF`, because the vector space itself is too small.

Extended on 2026-12-11: targets only have to agree up to a scalar. The public key is a system of homogeneous cubic forms (physical p. 1; Algorithm 8, p. 10), and `eval_public_key` sums only cubic monomials (`SIG_AlgorithmInstance.c:1739–1769`), so `P(λz) = λ³·P(z)`. Because `q − 1 = 2·17·41·47` is prime to 3, every `c ∈ F_q^*` has exactly one cube root, `c^43679`, and a signature `z` for target `h` becomes the signature `c^43679·z` for target `c·h`. A transfer therefore needs only two messages whose targets lie on one of the `(q^m − 1)/(q − 1)` lines through the origin. At 50% success this costs 2^96.23, 2^248.23 and 2^488.22 target evaluations, 8.0 bits less than for equal targets, and puts Facto-DSA-256 7.8 bits below its claim (2^249.14 at the optimal work per success). For one key per set in all nine trees, the verifier's evaluation of the scaled signature equalled `c·h` for 64 of 64 values of `c`, and the scaled signature was rejected on the original message. With the reference source compiled at `n = 2, m = 3`, 262,144 messages gave 7 proportional target pairs and no equal pair; the scaled signature of one signed message passed `sig_verify` on a message that was never signed.

### Proposed fixes

Bhabani Sankar Das proposes a signer-chosen salt of at least λ bits in the target, a target space with √(q^(m−1)) ≥ 2^λ, or a public map that is not homogeneous ([GitHub issue #186](https://github.com/ngcc-dev/ngcc-harness/issues/186)). These proposals are recorded and not evaluated.

### Reproducing

```sh
python3 sign-10/reproduce_target_width.py
```

The certificate checks the source dimensions and the shared unsalted signing/verifying input, then recomputes the three collision bounds.

```sh
sh sign-10/reproduce_projective_targets.sh
NGCC_LONG=1 sh sign-10/reproduce_projective_targets.sh
```

The second script checks the verifier lines in all nine trees. For one key per set and tree it scales an honest signature by 64 cube roots and compares the verifier's `eval_public_key` with the scaled target. It then compiles the unmodified reference source at `n = 2, m = 3` through a forced header, finds proportional targets among 262,144 messages, and verifies the transferred signature, with the unscaled signature and the original message as controls (about 40 seconds). `NGCC_LONG=1` uses `n = 3, m = 4` and 2^25 messages (about 3 minutes, 1.6 GB).

## sign-10-4: Honest signatures fix values of secret linear forms

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Facto-DSA-128, -256 and -512 reference implementations (executed); the optimized and resource-constrained implementations contain the same signing path (source; their -128 builds executed for the character forms)
Discovery: Moderate
Exploitation: Secret-dependent signature distribution measured with the signer's secret map; signing time selects signatures that satisfy one secret form; no key recovery or forgery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; signing-time report by LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; last-level character extension by Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-10-17
Follow-up source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FTBQYEBKL4OYS2SFURXOVHRSRGMU3T7G/) and [GitHub issue #185](https://github.com/ngcc-dev/ngcc-harness/issues/185)

Algorithm 10 (physical p. 12) completes a target, factors it into `A0·Y0` and then searches rescalings `lambda` in `F_q^*` (lines 17–19) before triangular inversion of `Q(X) = W`. Section 1.4.4 d) (p. 13) leaves the rescaling order as an "implementation rescaling schedule", and the signing-success analysis (p. 19) assumes the full set `Lambda = F_q^*`. Write `XY = S z` for a signature `z`, where `S` is the secret `2n x 2n` map. The reference signer builds `b` from `poly_one` times monic factors (`SIG_AlgorithmInstance.c:1071`), so `Y0` is monic. It sets `Y = scale^-1 · b` (`:1835`) and tries `scale = 1` first, before any random scale (`:2023–2024`). Whenever that first attempt succeeds, `Y_{n-1} = (S z)_{2n-1} = 1` exactly. A uniform preimage would make this value uniform on `F_q^*`, that is equal to 1 with probability `1/(q-1) = 1.5e-5`.

A second secret form is fixed in every signature. `invert_Q_rec()` takes the root `(f_sqrt(Delta) - beta)/(2a)` first (`:1450–1452`) and the negated root only on backtracking (`:1455–1459`), and `f_sqrt()` returns `Delta^((q+1)/4)` (`:167–172`), which is always a quadratic residue. Every `Q_i` is homogeneous, so at level 0 the negated-root subtree fails exactly when the principal one fails. Hence the quadratic character `chi(2 a_0 X_0) = +1` in every signature, where `a_0` and the first row of `S` are secret.

Through the public signing API, `(S z)_{2n-1} = 1` held in 6.5% of 2,000 Facto-DSA-128 signatures, 4.7% of 300 at -256 and 1 of 60 at -512, and `chi(2 a_0 (S z)_0) = +1` held in every signature at all three levels. The same signatures evaluated under an unrelated key's secret map gave no hits and a character of +1 about half the time, as did a fixed random public form. Every honest signature verified. The signer is therefore not the uniform preimage sampler assumed by the specification's signing analysis, and each signature discloses a fixed value of one secret linear form with a few per cent probability and one character bit of each of two others deterministically.

The measurement uses the secret key as a test statistic. No public-only extraction or key-recovery route is known: recovering the fixed row from a few per cent of inliers is a noisy hyperplane problem, and the character leak is a hidden-linear-form problem with no known efficient solver. The specification's Assumption 1 (p. 22) states hardness given a signing-preimage oracle, so this contradicts no stated theorem; it shows that the oracle discloses deterministic secret structure. The same code paths appear in the optimized and resource-constrained implementations; their -128 builds were executed only for the character forms (see below).

Extended on 2026-12-05: signing time reveals which signatures satisfy `(S z)_(2n−1) = 1`. Section 3.3 (physical p. 36) states that the implementations are not constant time. That form holds when the first rescaling, `scale = 1` (`SIG_AlgorithmInstance.c:2022–2024`), succeeds, and that attempt returns early. We signed 20,000 distinct messages with fresh DRBG seeds (GCC 15.2, Makefile flags). The form held for 7.8% of all signatures, but for 78 of the fastest 200 (binomial z = 16.4). Under Clang 21.1 the figures were 7.8% and 34 of the fastest 100. A timing observer can thus select a subset rich in signatures that fix one secret row of `S`. Recovering that row from the noisy subset was not attempted. The poster's cross-key timing differences used a fixed DRBG seed.

Extended on 2026-12-11: the last level of the inversion fixes the character of a third secret form. At `i = n-1` there is no further level, so `invert_Q_rec()` returns the principal root at once (`:1453`; optimized `:1487–1488`, resource `:1483–1484`) and never tries the negated root there. The form `l_(n-1)(X) = 2 a_(n-1) X_(n-1) + b_(n-1)(X_0, …, X_(n-2))`, whose coefficients are entries of the secret `Q`, then equals `f_sqrt(Delta)`, a quadratic residue. Through the public signing API, `chi(l_(n-1)(S z)) = +1` held in 2,000 of 2,000 Facto-DSA-128 signatures, 300 of 300 at -256 and 60 of 60 at -512, while the same form of an unrelated key gave 983, 155 and 29; the optimized and resource-constrained -128 builds gave 200 of 200 each. A copy whose last level picks the root's sign at random gave 211 of 400, and all its signatures verified. Levels above the leaf keep the principal root whenever their subtree succeeds, so their characters lean towards +1: level `n-2` gave 263 of 400, 188 of 300 and 218 of 300, while levels further up stay near one half. Recovering a form from its quadratic character is again a hidden-linear-form problem; no key recovery follows.

### Reproducing

```sh
python3 sign-10/reproduce_signature_leak.py
```

The script checks the six source patterns in all nine trees, then signs 2,000, 300 and 60 messages through `sign-10/lib/libFacto-DSA-*.so` and evaluates the secret forms (about 15 seconds). Its controls are honest verification, rejection of mutated signatures and changed messages, an unrelated key's secret forms and a random public form, and it requires the character of the last-level form to be +1 in every signature, with the unrelated key's form as a control; `NGCC_LONG=1` signs 8,000, 1,000 and 300 messages.

```sh
sh sign-10/reproduce_signing_timing.sh
```

This script builds Facto-DSA-128 reference with the Makefile flags and times 20,000 verified signatures. It compares the rate of `(S z)_19 = 1` among the fastest 1% with the overall rate, and takes about 30 seconds; `NGCC_LONG=1` uses 60,000 signatures.

## sign-10-5: The hash-to-field input uses a per-level label and a block counter that the specification does not have

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Facto-DSA-128, -256 and -512; reference, optimized and resource-constrained implementations
Discovery: Trivial
Exploitation: A signer or verifier written from the specification computes a different target `h`; no forgery or key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance, in this candidate's specification notes of 2026-09-21; independently reported by Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, using MechCrypto
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-10_Facto-DSA)

Section 1.4.2 (physical p. 6) lists one domain label, `FDSA-H`, and defines the signing target as `h = HashToField(FDSA-H || pkh || M)`. Algorithm 3 (physical p. 9) reads 16-bit words from one stream `B = XOF(label || data)`. Sign and Verify call it with the label `FDSA-H` (Algorithm 10 line 7, physical p. 12; Algorithm 11 line 11, physical p. 14).

The submitted `xof_field` hashes a different string in two ways. The label is `"FDSA-H-128"`, `"FDSA-H-256"` or `"FDSA-H-512"` according to the parameter set (`SIG_AlgorithmInstance.c:1487` in the reference trees, `:1521–1522` optimized, `:1517–1518` resource-constrained). The input also ends with a four-byte big-endian block counter that the specification does not mention: the buffer length includes four extra bytes (`:1495`), and each 128-byte block is `pseudoXOF(label || pkh || M || ctr)` with `ctr` starting at zero (`:1508–1514`). Even the first block therefore differs from `XOF(label || data)`. Signing and verification both use this function (`:1996`, `:2067`).

An implementation that follows the specification derives a different `h` for every message, so its signatures do not verify under the submitted code, and the submitted signatures do not verify under it. The nine submitted trees agree with each other and with the KATs, so the code resolves the question in one way. Physical p. 36 says that the hash input carries "parameter set domain separation", which matches the code's labels; the label table does not. The counter is absent from Algorithm 3. This is a conflict between specification and code and not a misprint.

### Reproducing

```sh
grep -n '"FDSA-H' "sign-10/Implementations and Test_Vectors/Implementations"/*/*/SIG_AlgorithmInstance.c
```

This is a source witness.

## sign-10-6: Concurrent key generations share a static randomness pool and can give two callers one key pair

Severity: High
Status: Confirmed
Layer: Implementation
Affected: Facto-DSA-128 reference and optimized implementations (one key pair returned to two callers); Facto-DSA-256 optimized (partial sharing); all nine trees keep the pool (source)
Discovery: Moderate
Exploitation: When threads of one process generate keys at the same time on busy CPUs, about 1% of Facto-DSA-128 caller pairs receive the same key pair, so each caller can sign under the other's public key
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool; concurrent key-generation analysis by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-05
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/FTBQYEBKL4OYS2SFURXOVHRSRGMU3T7G/)

All key-generation and signing randomness passes through the file-scope buffer `rnd_pool[4096]` and its index `rnd_pool_pos` (`Reference_Implementation/Facto-DSA-128/SIG_AlgorithmInstance.c:103–104`; 512 bytes in the resource-constrained trees). `sig_keygen` and `sig_sign` set the index to the end on entry (`:1891`, `:1976`). `random_byte_pooled` refills the whole buffer from the DRBG at the end, and otherwise returns `rnd_pool[rnd_pool_pos++]` without a lock (`:216–226`). Key generation draws `S`, `T`, `Q` and `R` through it (`:1910–1923`), and one Facto-DSA-128 key uses one buffer fill. Concurrent callers therefore read overlapping bytes.

In each trial, four threads called `sig_keygen` at once in a fresh process, built with the Makefile flags. The ICCS DRBG, which is itself not thread-safe, was serialised so that only the candidate's state was shared. With more runnable threads than CPUs:
- 14–19 of 1,824 reference pairs (GCC 15.2, Clang 21.1), and 11–20 optimized pairs, received the same key pair;
- a signature made with one caller's secret key, on a message the other never signed, then verified under the other's public key;
- a further 13–28% of reference pairs shared over half of the 1,547 secret-key words.

Sequential calls, and a copy with a per-thread pool, shared at most 115 words and no key, and every key signed and verified for itself. Optimized Facto-DSA-256 pairs shared up to 1,180 of 5,831 words, the reference-256 and resource trees showed little or no sharing, and -512 was not run.

The ICCS API does not promise thread safety, and the single-threaded game is unaffected. No attacker input is needed: the second caller only has to generate a key in the same process at the same time. Concurrent signing also shares the pool, but all 14,400 concurrent signatures verified.

Fix: Keep the pool in per-call or per-thread storage, and serialise access to the DRBG.

### Reproducing

```sh
sh sign-10/reproduce_concurrent_keygen.sh
```

The script checks the pool declarations in all nine trees and builds Facto-DSA-128 reference with the Makefile flags. It runs about 300 four-thread trials, several processes at once, with sequential and per-thread-pool controls. It takes about 10 seconds; `NGCC_LONG=1` runs 1,500 trials.

## sign-10-7: The homogeneous public map breaks Assumption 1, so Theorem 1 gives no bound

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Facto-DSA-128, -256 and -512 specification (Assumption 1 and Theorem 1)
Discovery: Moderate
Exploitation: Proof gap: one query to the target-excluding oracle inverts the challenge target, so the reduction certifies nothing; no further attack on the scheme follows
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance (the equal-target BadH event); inversion through the target-excluding oracle by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11
Original source: [GitHub issue #186](https://github.com/ngcc-dev/ngcc-harness/issues/186)

The proof with signing queries reduces to Assumption 1 (physical p. 22): given (P, h*) and an oracle O_pre that returns a preimage of any target h ≠ h* and ⊥ on h*, no feasible algorithm finds z* with P(z*) = h*. The public map is a system of homogeneous cubic forms (p. 1; Algorithm 8, p. 10; `eval_public_key` sums only cubic monomials, `SIG_AlgorithmInstance.c:1739–1769`), so P(λz) = λ³·P(z). The query 8·h* differs from h*, so O_pre answers it with some z where P(z) = 8·h*, and then P(z/2) = P(z)/8 = h*. Because gcd(3, q − 1) = 1 for q = 65519, every c in F_q^* has a cube root, so any c ≠ 1 serves. The assumption is false for the submitted key distribution after one oracle query, and Theorem 1 (p. 24), which rests on it, gives no bound. The BadH event (p. 22) also counts only equal targets, although targets equal up to a scalar already let one signature answer for another message.

For one key per parameter set in all nine trees, the verifier's evaluation of c^(1/3)·z equalled c·h for 64 of 64 random c. Salting the hash target does not repair the assumption, which concerns inversion of P itself. This is a defect of the reduction; no further attack on the scheme follows from it.

Fix: Exclude the whole line {c·h* : c ∈ F_q^*} from O_pre and count scalar-equivalent targets in BadH, or state the assumption for a public map without this scaling symmetry.

### Reproducing

```sh
sh sign-10/reproduce_projective_targets.sh
```

The script checks the verifier lines in all nine trees and, for one key per set and tree, checks P(c^(1/3)·z) = c·P(z) for 64 values of c; the oracle step above is the case c = 8 followed by scaling by 1/2.
