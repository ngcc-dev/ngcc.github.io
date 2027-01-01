<!-- synchronized report: sign-27/report.md -->
Candidate: SQIsignTriangle
Family: Isogeny/quaternion signature
Archive: [SQIsignTriangle.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/SQIsignTriangle.zip) (SHA-256: `f4afa484e450e2adf4b5f9c867fb199d0d0e22d66a3eafbc8c4738744fb62c58`)

## sign-27-1: Malformed signatures or public keys abort or hang the verifier

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All four parameter sets, reference and optimized implementations; the aborts need assertions (the bundled project's documented default build and the harness build); the hangs occur in the submitted Release build and, for auxiliary coefficients with Re(A^2) = 2, also with assertions
Discovery: Trivial
Exploitation: One unauthenticated signature, or one crafted public key, aborts a verifier built with assertions or keeps the verifier in an endless loop on one core; for coefficients with Re(A^2) = 2 the loop occurs with and without assertions; no forgery or key recovery shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; singular-curve and release-build extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; extension to Re(A^2) = 2 coefficients, the public-key route and assertion builds by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [GitHub issue #71](https://github.com/ngcc-dev/ngcc-harness/issues/71)

The verifier decodes the whole signature, including the auxiliary basis, before `new_protocols_verify` checks anything (`sqisign.c:75–78`, `encode_verification.c:284–297`). `compressed_aux_basis_from_bytes` checks two decoded values only with `assert`. One is the response exponent `e_rsp` (`encode_verification.c:216`). The other is the auxiliary curve coefficient `E_aux_A` (lines 219–220), which `ec_curve_verify_A` rejects only when it is 2 or −2, the singular Montgomery curves (`ec.c:168–181`). An all-zero signature fails the first assertion and `E_aux_A = ±2` fails the second, so a verifier built with assertions, such as the harness build, calls `abort()`.

The submitted `build.sh` and `CMakeLists.txt` select CMake's Release type, which compiles every source with `-O3 -DNDEBUG`. That build rejects the all-zero signature. With `E_aux_A = ±2`, however, decoding continues into `ec_curve_to_basis_2f_to_hint` (`basis.c:292–335`). Since ±2 lies in F_p, it is a square in F_{p^2}, so `find_nqr_factor` (`basis.c:172–233`) searches for z = 1 + ib with A^2(z−1) − z^2 a non-square. For A^2 = 4, this value is −(z−2)^2 = (i(z−2))^2, a square for every b, so the loop at lines 189–217 never ends.

We built copies of all eight trees with their own CMake files. Honest signatures verified within 1.3 s, and a changed message was rejected. The same signatures with `E_aux_A` set to 2 or −2 were still running when stopped after 20–60 s, and after 300 s at level 6, where the honest call took 0.92 s. A debugger placed the loop in `find_nqr_factor`. With assertions, all eight trees aborted at line 220. A single signature thus terminates the verifier or occupies a core indefinitely.

Extended on 2026-12-11: the loop is not limited to the singular curves. For z = 1 + ib the tested value is A^2(z − 1) − z^2 = (b^2 − b·Im(A^2) − 1) + ib(Re(A^2) − 2). When Re(A^2) = 2 it lies in F_p for every b. Every element of F_p is a square in F_{p^2}, so `find_nqr_factor` never succeeds (`basis.c:189–217`), and its `uint16_t` counter wraps with no exhaustion check. The search runs whenever A is a square in F_{p^2}. About p of the p^2 coefficients have Re(A^2) = 2; one example is A = √2 ∈ F_p, which exists because p ≡ 7 mod 8. `ec_curve_verify_A` rejects only A = ±2 (`ec.c:169–181`), so such a signature also passes the assertion. A public key with this A and hint byte 0x01 reaches the same loop from b = 128 through `ec_curve_to_basis_2f_from_hint` (`basis.c:358–366`, called at `verify.c:38`). The decoder also trusts the hint's low bit as the branch: with hint 0x00 on a key whose A is a square, `find_nA_x_coord` fails its assertion (`basis.c:239`).

We built each level's reference tree with the Release flags (`-O3 -DNDEBUG`) and with the bundled project's default flags, which keep assertions. A signature with E_aux_A = √2, a signature with another square coefficient with Re(A^2) = 2, and a public key A = √2 with hint 0x01 under an honest signature were each still running after 5 s, having used 5 s of CPU, in both builds at all four levels. For both crafted coefficients the tested value had zero imaginary part for all 65,536 counter values. The honest signature, a changed message, E_aux_A = 2 + i (Re(A^2) = 3), and the A = √2 key with hint 0x03 returned at once. An honest key with hint 0x00 aborted the assertion builds at `basis.c:239` and was rejected by the Release builds.

Fix: Return an error from decoding for an out-of-range `e_rsp` or a singular `E_aux_A`, bound both basis searches and fail when they are exhausted (rejecting A = ±2 alone does not stop the Re(A^2) = 2 loop), and check the public-key hint's branch bit against the curve instead of asserting it.

### Reproducing

```sh
make -C sign-27 lib/libSQIsignTriangle_lvl1.so
make -C security ngcc_security
security/ngcc_security sign-27/lib/libSQIsignTriangle_lvl1.so sig-zero
sh sign-27/reproduce_singular_aux_curve.sh
```

The third command intentionally aborts with `encode_verification.c:216` and exit status 134; `make -C sign-27 test-SQIsignTriangle_lvl1` is the honest control. The script builds a copy of the level-1 reference tree with its CMake files, once as Release and once with assertions, and links a driver in place of `KAT_SIG.c`. It requires the honest and changed-message results, `-DNDEBUG` in the Release compile commands, the abort at line 220, and a Release call still running after 10 s. It takes about 45 seconds. `NGCC_LONG=1` covers all eight trees in about 6.5 minutes.

```sh
sh sign-27/reproduce_crafted_curve_hang.sh
NGCC_LONG=1 sh sign-27/reproduce_crafted_curve_hang.sh
```

The last script checks the cited lines in all eight trees and builds the Level-1 reference tree with the Release flags and with assertions enabled. It runs every case in a child process with a 5-second limit (`NGCC_HANG_SECS`). It takes about 20 seconds; `NGCC_LONG=1` adds Levels 2, 5 and 6, about 3 minutes. Unlike the script above, it does not need the CMake files.

## sign-27-2: Triangle prime sizing relies on the former square-root attack cost

Severity: Critical
Status: Lead
Layer: Design
Affected: Level-1 has a published concrete below-target lead; all four parameter sets use the superseded prime-sizing rationale
Discovery: Moderate
Exploitation: The published fixed-memory estimate for the exact Level-1 prime straddles the consistently counted AES-128 gate target; no full-size key recovery has been run
Credit: Yintong Luo (GitHub @yintong16); concrete reassessment by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; underlying algorithm by Benjamin Wesolowski
Date: 2026-09-23
Original source: [GitHub issue #10 and its attached cost model](https://github.com/ngcc-dev/ngcc-harness/issues/10)

Section 5.3 selects `p` by requiring `p^1/2 > 2^λ` and states that the One Endomorphism Problem is equivalent to the underlying isogeny problem. The submitted Level-1 prime already fails that stated rule: for `p = 5·2^248-1`, `p^1/2 ≈ 2^125.2 < 2^128`. The following concrete-security paragraph lists only `λ ∈ {160,256,512}`, omitting the 128-bit set. [Wesolowski, ePrint 2026/1486](https://eprint.iacr.org/2026/1486) improves the underlying problem to `p^(1/3+o(1))` time and memory. [Ouyang, Wei and Xu](https://arxiv.org/abs/2610.21488) subsequently proved the smoothness property used by the algorithm, making that asymptotic result unconditional.

[Mamah's concrete analysis](https://eprint.iacr.org/2026/1821) evaluates the **exact** submitted Level-1 prime `p = 5·2^248-1`. With at most `2^80` stored entries it estimates `2^[138.78,143.51]` gates for the full attack. The same table estimates the old square-root HyperSolver attack at `2^143` gates on that prime, equal to the usual AES-128 key-search reference when both sides are counted in elementary gates. Thus the submitted prime already had essentially no margin under the old estimate, while the new estimate gains between zero and about 4.2 bits. Its interval straddles the target, but its midpoint, about `2^141.1`, is below it. This supplies a quantified candidate-specific route and therefore a **Critical Lead**, but not a confirmed break.

Publication update: [ePrint 2026/1821](https://eprint.iacr.org/2026/1821) was revised on 2026-10-30. Its [revised Table 4](https://eprint.iacr.asia/2026/1821.pdf) retains the `2^[138.78,143.51]` gate interval and `2^143` HyperSolver comparator for this exact prime. The paper says other running-time estimates were adjusted; those revised calculations have not been separately reproduced here. This finding remains Critical / Lead.

[HyperSolver, ePrint 2026/1823](https://eprint.iacr.org/2026/1823), revised on 2026-12-03, gives its own figure for this prime: `2^126.28` to `2^126.78` Fp multiplications. The square-root attack alone therefore falls below `2^143` gates if an Fp multiplication can be built from fewer than `2^16.22` gates.

[Jao and Mamah, ePrint 2026/3138](https://eprint.iacr.org/2026/3138) (posted 2026-12-01, revised 2026-12-10) speed up list construction in the same claw search. For the SQIsign v2.0 level-I prime (`p ≈ 2^251`, the prime above) their cost model reduces it by 3.1 to 4.9 bits relative to the original algorithm with the same smoothness bound and list bound, and by 6.8 to 8.6 bits if their word-size arithmetic gain carries over (Table 8, physical p. 28). They give no revised full-attack cost, and leave the claw probability, the choice of `B` and memory-bounded variants open, so the interval above has not been recomputed.

[SQIsign v3](https://sqisign.org/spec/sqisign-20260901.pdf) now uses approximately 326-, 505- and 669-bit primes for 128-, 192- and 256-bit targets. This is independent parameter-selection evidence, not an attack threshold for SQIsignTriangle. The 160-, 256- and 512-bit profiles use the same superseded sizing rule, but Mamah's practical-memory study does not give candidate-specific below-target costs for them. No full-size key recovery or forgery was run.

Reclassified from Medium to Critical on 2026-10-16. The status remains Lead because the estimate is model-dependent and straddles the target.

### Reproducing

Compare §5.3 and Table 6 of `sign-27-spec.pdf` with the cited papers and [issue model](https://github.com/user-attachments/files/32554686/w26_estimate.py). The submitted Level-1 prime is exactly the Level-I prime used in Table 4 of the concrete analysis.

## sign-27-3: A known signature transfers to a new message in about 2^(lambda/2) work

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All four SQIsignTriangle parameter sets
Discovery: Moderate
Exploitation: About 2^64, 2^80, 2^128, or 2^256 classical hash trials; about 2^(lambda/4) generic quantum queries
Credit: Tako Boris Fouotsa
Date: 2026-09-26
Original source: [Fouotsa's PKC Forum post and attached analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F3RT6SYIAB7MLENH3OUBX6OSWQQTJ2LE/)
Follow-up source: [SQIsignTriangle team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AD6OWNGXIO365OS2TU27TNSBKKCJZV4T/)

A signature exposes its response degree `q`; its auxiliary curve and torsion data recover the same commitment independently of the message. Verification hashes the public-key curve, commitment curve and message to `(c1,c2)`, then checks `q mod c1 = c2`. A forger therefore keeps any valid signature and searches for a different message whose challenge satisfies that single congruence.

Each challenge component is only `lambda/2` bits: the implementation sets `byte_len = SECURITY_BITS / 16` and imports that many bytes into each integer, agreeing with the specification's challenge interval of size `2^(lambda/2)`. The verifier checks `(q - c2) mod c1 = 0` without requiring `c2 < c1`, so several `c2` values can succeed for one `c1`; either codomain component can also supply `c1`. The search still costs on the order of `2^(lambda/2)` classical trials, rather than the claimed `2^lambda`. Grover search uses about `2^(lambda/4)` generic quantum queries or iterations; no end-to-end gate cost is claimed. A chosen-message signing query supplies the starting signature, making this a direct EUF-CMA attack. It violates every claimed classical security level and is therefore Critical, even though the larger instances remain computationally infeasible.

### Reproducing

```sh
python3 sign-27/reproduce_modular_challenge.py
```

The witness checks relevant expressions in the archived source, prints the four full-size costs, constructs two distinct accepting challenge pairs for one response degree, and models the hash-to-prime/congruence search in Python at a scaled 16-bit security parameter. It does not call the submitted verifier.

## sign-27-4: Distinct challenges can share the identical response, invalidating special soundness

Severity: Medium
Status: Proof gap
Layer: Design
Affected: The SQIsignTriangle special-soundness argument for all four parameter sets
Discovery: Moderate
Exploitation: Deterministic counterexample to the stated soundness lemma; no additional forgery demonstrated
Credit: Tako Boris Fouotsa
Date: 2026-09-26
Original source: [Fouotsa's PKC Forum post and attached analysis](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/F3RT6SYIAB7MLENH3OUBX6OSWQQTJ2LE/)
Follow-up source: [SQIsignTriangle team's confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AD6OWNGXIO365OS2TU27TNSBKKCJZV4T/)

The proof claims that two accepting transcripts with the same commitment and distinct challenges yield two different response isogenies, except with negligible probability. That implication is false. In the submitted hash-to-challenge implementation, given one response of degree `q`, choose any different accepted prime `c1'` and set `c2' = q mod c1'`; the unchanged response is valid for the distinct challenge `(c1',c2')`. In the proof's shifted interval description, one instead samples `c1'` until this remainder lies in the stated interval. Composing the two identical responses in the extractor produces a scalar endomorphism, not the required non-scalar witness.

This is a deterministic counterexample to the stated two-special-soundness claim, not merely a loose probability bound. It does not establish an additional forgery, so it is tracked as a proof failure rather than a Critical break.

### Reproducing

```sh
python3 sign-27/reproduce_modular_challenge.py
```

The script models two distinct prime challenges that accept the same fixed degree and checks the corresponding congruences. It checks the submitted source expressions statically but does not execute `verify.c`.

## sign-27-5: Response rescaling gives a practical fresh-message forgery

Severity: Critical
Status: Confirmed
Layer: Design
Affected: All four submitted SQIsignTriangle parameter sets
Discovery: Non-trivial
Exploitation: One signing query for an eligible response, followed by public verifier-scale work; all 12 full-size trials forged within one second on this host
Credit: Martin Feussner, with OpenAI Codex (Daybreak Blue) assistance
Date: 2026-09-27
Original source: [Feussner's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/DYDMQ7SEI5DPVVP6IL27J63YODLVUPE3/) and [pinned public analysis and reproducer](https://github.com/martinfeussner/NGCC-Signature-Audit/tree/66c991978995c17d1514825a9e9d2ff6810bb22a/SQIsignTriangle)

The specified response has a scaling symmetry. Verification constructs its kernel from `([q]P_pk,P_aux)` and `([q]Q_pk,Q_aux)`. Given an odd replacement `q'` with the same bit length, set `u = q' q^-1 mod 2^e` and multiply all four serialized auxiliary-basis coefficients by `u mod 2^e`. Both reconstructed kernel generators are then multiplied by the same unit, so the subgroup, quotient, and unordered codomain `j`-invariants are unchanged.

SQIsignTriangle claims EUF-CMA security (§6.4, Theorem 4), which one signing query suffices to violate. For a fresh target message, the attacker publicly recovers the two codomain factors and their challenges `(c1,c2)`, then chooses an odd `e`-bit `q'` satisfying `q' = c2 mod c1`. The public condition `2^(e-1) > 2c1` is sufficient to ensure such a representative. The verifier reconstructs the original kernel but accepts the replacement response against the target challenge. No message search is needed; this is a direct EUF-CMA forgery rather than signature malleability.

We reran three deterministic fresh-key trials at each of the 128-, 160-, 256-, and 512-bit sets. Every first response met the sufficient condition; every transformed signature was accepted on its unqueried target and rejected on its source, while the genuine signature showed the opposite behavior. The observed response exponents were 219–895 and all 12 public transformations completed in under one second on this host. The submission gives no lower-tail bound for honest response sizes, so this establishes practical success on the tested executions rather than a proof that every first response is eligible; an attacker can request another signature after an ineligible response.

### Proposed fixes

The [SQIsignTriangle team's 2026-09-29 response](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/LPKVMFEKL6SOLLJBMLYNMXCNQNL5R4P7/) proposes checking the actual response degree for the challenged codomain factor using Weil pairings and the degree bound, and clarifying a canonical commitment encoding for the hash input. It credits Tako Boris Fouotsa with the earlier missing-check observation and canonical-encoding proposal. This records the submitters' proposal without evaluating it.

### Reproducing

```sh
make -C sign-27 exploit-response-rescaling
```

The wrapper checks out the pinned public reproducer, which builds the unmodified submitted verifier and runs the four source/target controls for three fresh keys at every level. It requires Git, GNU Make, Python 3, GCC, and GMP development headers.

## sign-27-6: High bits of the auxiliary-basis coefficients are never authenticated

Severity: High
Status: Confirmed
Layer: Implementation
Affected: SQIsignTriangle Levels 1, 2, 5 and 6, reference and optimized implementations (`encode_verification.c` is byte-identical in all eight trees)
Discovery: Trivial
Exploitation: Every unused high coefficient bit can be changed independently and the signature still verifies for the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-10-17

A SQIsignTriangle signature encodes the auxiliary curve, four coefficients `r1, r2, s1, s2` of `SQISIGNTRIANGLE_BASIS_COEFF_BYTES` bytes each, and `q` in a field of the same width (`encode_verification.c:284–297`). `compressed_aux_basis_from_bytes` reads each coefficient into a full-width integer. It then uses the coefficients only through `ec_biscalar_mul(..., e_rsp, ...)` and `mp_mod_2exp(..., e_rsp, ...)`, where `e_rsp = bitsize(q)` (`encode_verification.c:202–241`). Coefficient bits at positions `>= e_rsp` are never read and never required to be zero. Equivalently, adding any multiple of `2^e_rsp` to a coefficient leaves the decoded auxiliary basis unchanged.

The number of unused bits depends on `q` in each signature. In the native fresh-process run, `e_rsp` was 211, 273, 445 and 894 at Levels 1, 2, 5 and 6. This left 52, 28, 12 and 8 unused bits, and every one of them could be flipped on its own and still verify. Setting all of them at once, and adding random multiples of `2^e_rsp` to all four coefficients, also verified. Flipping bit 0 or bit `e_rsp/2` of any coefficient, and changing the message, was rejected. The earlier run used different signatures and found 8, 28, 28 and 4 unused bits.

The submission states its security as EUF-CMA (§6.4, p. 54), and its feature list (p. 60) states that the scheme "achieves strong EUF-CMA security". These aliases are new valid signatures on already-signed messages, so they violate that explicit strong-unforgeability claim and the finding is rated High. They yield no signature on a new message, so the required EUF-CMA property is not broken. Canonical decoding should reject coefficients `>= 2^e_rsp`.

### Reproducing

```sh
python3 sign-27/reproduce_coefficient_high_bits.py
```

The script signs once per level and verifies every single unused-bit flip, the all-bits and random-multiple variants, and the used-bit and message controls. Each verification is the first library call in its own fresh process. It takes about 20 seconds.

## sign-27-7: The implemented challenge lies outside the challenge space of the security proof

Severity: Medium
Status: Proof gap
Layer: Design
Affected: All four SQIsignTriangle parameter sets; the challenge routine is byte-identical in the eight reference and optimized trees
Discovery: Moderate
Exploitation: The proof's simulation, extraction and challenge-guessing steps do not cover the submitted challenge distribution; no additional forgery demonstrated
Credit: Xifeng Jin (CertiK), with OpenAI Codex assistance
Date: 2026-11-15
Original source: [Jin's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/GDCD26OKJ46624KA5WRRFTQE3ARN5ORY/)

The security analysis samples both challenge components from `{2^(λ/2), …, 2^(λ/2+1)}` (Experiment 1, §6.1, physical p. 49) and takes the square of that interval as the challenge space, so that `|C| ≥ 2^λ` and the challenge-guessing term is `2^-λ` (Theorem 4, §6.4, physical pp. 54–55). Lemma 2's extraction bound counts collisions using `c1′ ≥ 2^(λ/2)` (physical pp. 51–52).

The submitted routine cannot output such a challenge. `hash_to_challenge_prime_with_pk_j` imports `SECURITY_BITS/16` bytes for each component, so both are below `2^(λ/2)`, and it accepts `c1` only if it is a prime congruent to 3 modulo 4 (`src/verification/ref/lvlx/common.c:40–69`). The specification's own description of the routine says the same (§7.2, physical p. 57). The two ranges are disjoint at every level. The congruence alone limits the implemented space to `2^(λ−2)` pairs, and primality brings it to about `2^121.5` at λ = 128 by the prime number theorem.

Three steps of the proof therefore do not apply to the scheme as submitted. Theorem 2's simulator draws its hints from Experiment 1, and a distinguisher separates them from real transcripts by the size of `c1`. Lemma 2's counting argument needs `c1′ ≥ 2^(λ/2)`, and the implemented `c1′` is always smaller. Theorem 4's substitution `1/|C| ≤ 2^-λ` overstates the implemented space. This is a statement about what the proof covers; it is not a new forgery or a cost estimate for the implemented scheme.

### Reproducing

```sh
d=sign-27/Implementations/Reference_Implementation/SQIsignTriangle_lvl1/sqisigntriangle
sed -n '40,69p' "$d/src/verification/ref/lvlx/common.c"
pdftotext -f 49 -l 49 -layout sign-27/sign-27-spec.pdf - | grep -A6 'Experiment 1'
pdftotext -f 55 -l 55 -layout sign-27/sign-27-spec.pdf - | grep -B1 'guessing term'
```

This is a source and specification witness: the routine's `byte_len = SECURITY_BITS / 16`, the proof's sampling interval and its challenge-space statement.

## sign-27-8: Theorem 4's commitment-replacement term leaves the EUF-CMA bound vacuous within the query budget at Levels 1 and 2

Severity: High
Status: Proof gap
Layer: Design
Affected: SQIsignTriangle Level 1 (λ = 128) and Level 2 (λ = 160); the term stays negligible at Levels 5 and 6
Discovery: Trivial
Exploitation: Proof gap; at Level 1 the term reaches 1 with 2^61.2 hash queries and 2^64 signatures; no forgery follows from the term
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Theorem 4 (§6.4, physical p. 54) bounds a forger's advantage by (q+1)(Adv^{s-hint-OneEnd} + Adv^{s-hint-dist} + s/√p + 2^-λ) + (q+s+1)s·15/p, where q and s count random-oracle and signing queries. The s/√p term is Theorem 2's commitment-replacement loss (physical p. 53): each honest commitment is replaced by a curve from the stationary distribution at a cost of (1/2)√(p/Dmix), loosened to 1/√p using Dmix > p^2. Dmix is the smallest prime above 2^(4λ) (Lemma 1, physical p. 51); the code samples commitments of norm COM_DEGREE = 2^512 + 75 at Level 1 and 2^640 + 115 at Level 2 (`sign.c:23`, `precomp/ref/lvlN/torsion_constants.c`).

With p = 5·2^248 − 1 (log2 p = 250.32), the Level-1 term (q+1)s/√p is 2^18.8 at q = 2^80 and s = 2^64, and 2^34.8 at q = s = 2^80. It reaches 1 at q = 2^61.2 hash queries for s = 2^64. Without the loosening, (q+1)s·(1/2)√(p/Dmix) is still 2^28.2 at q = s = 2^80. At Level 2 (log2 p = 312.17) the printed term is 2^3.9 at q = s = 2^80 and 2^-12.1 at s = 2^64. Within the 2^80 evaluation budget the theorem therefore certifies nothing at Levels 1 and 2. At Levels 5 and 6 the term stays below 2^-92.

The specification's "Remark on signing limits" (physical p. 55) computes the Level-2 value as 2^-16, using p ≈ 2^320, and says it "is not sufficient to give an 80-bit concrete security margin". It proposes Dmix ≥ p^3, but the submitted parameters and code keep Dmix ≈ 2^(4λ). This is a shortfall of the reduction for the submitted parameters. No forgery or key recovery follows from the term.

Fix: Choose Dmix so that (q+1)s·√(p/Dmix) stays negligible at q = s = 2^80 (the specification's Dmix ≥ p^3 suffices), in both the specification and COM_DEGREE.

### Reproducing

```sh
python3 sign-27/reproduce_commitment_replacement_bound.py
```

The script checks the theorem, lemma and remark text on physical pp. 51 and 53–55. It reads each level's prime and COM_DEGREE from the source, checks that COM_DEGREE is a prime less than 2^12 above 2^(4λ) and exceeds p^2, and evaluates the term. It needs pdftotext and runs in about a second.

## sign-27-9: Negated auxiliary-basis coefficients, or the −A model of the auxiliary curve, give another valid signature

Severity: High
Status: Confirmed
Layer: Implementation
Affected: SQIsignTriangle Levels 1, 2, 5 and 6, reference and optimized implementations (`encode_verification.c` is byte-identical in all eight trees)
Discovery: Moderate
Exploitation: Public transformation of any valid signature into byte-distinct signatures on the same message; no fresh-message forgery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

A signature holds E_aux_A, four coefficients r1, r2, s1, s2 of the auxiliary basis relative to E_aux's canonical basis, and q (`encode_verification.c:173–199,269–281`). The decoder recomputes the canonical basis from E_aux_A and rebuilds x(P_aux), x(Q_aux) and x(P_aux − Q_aux) from (r1, r2), (s1, s2) and their difference (`:201–241`). Two further encodings of the same response verify. First, x-only points do not carry a common sign, so (−r1, −r2, −s1, −s2) mod 2^e_rsp gives the same basis. Second, A and −A define isomorphic curves via (x, y) ↦ (−x, iy). Mapping the decoded basis by x ↦ −x and re-encoding it with the submitted `new_signature_to_bytes` gives a new curve field and new coefficients. All these coefficients are below 2^e_rsp, so rejecting coefficient bits at or above e_rsp removes neither alias. The coefficient negation is the M ↦ −M sign ambiguity that Ray describes for the basis-change matrix of NIST SQIsign ([ePrint 2026/1305](https://eprint.iacr.org/2026/1305), §3).

We built the reference trees with the harness Makefile flags, made one signature per level and verified each case in a separate child process. Both transformed signatures verified for the original message at all four levels, and were rejected for a changed message. Negating only r1 and r2, and writing −A without transporting the basis, were rejected. The negated signatures differ from the original in 112, 140, 224 and 448 bytes, the −A ones in 118, 217, 352 and 704 bytes (Levels 1, 2, 5, 6). The other Montgomery models of E_aux were not tried.

The submission states EUF-CMA security (§6.4, physical p. 54) and lists "strong EUF-CMA security" among its features (physical p. 60). These are new valid signatures on already signed messages, so they violate that claim; they give no signature on a new message.

Fix: Serialise canonically: fix one Montgomery model of E_aux, fix the sign of the coefficients (for example, require the first nonzero coefficient to be below 2^(e_rsp−1)), and reject every other encoding.

### Reproducing

```sh
sh sign-27/reproduce_aux_basis_aliases.sh
```

The script checks the cited decoder lines in all eight trees, then builds each level's reference tree with `sign-27/reproduce_aux_basis_aliases.c` into a temporary directory and runs the honest, transformed and control verifications in child processes. It needs GMP and takes about 30 seconds.

## sign-27-10: Signing runs variable-time GMP arithmetic on secret ideals, although the specification lists constant-time signing

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: SQIsignTriangle Levels 1, 2, 5 and 6, reference and optimized implementations, by source (byte-identical in all eight trees)
Discovery: Moderate
Exploitation: Source-level trace of secret-ideal lattices and a secret-derived norm processed with GMP in key generation, every commitment and every signature; no channel measured, no key recovery
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-11

Signing builds `lideal_cra` from the secret ideal (`sign.c:101,109`) and translates it to an isogeny (`:111`), as do the commitment (`:28`) and key generation (`keygen.c:39`). The translation, `dim2id2iso_ideal_to_isogeny_clapotis`, inverts the secret-derived norm d1 modulo 2^f with `ibz_invmod` (`dim2id2iso.c:433,483`), which is GMP's `mpz_invert` (`intbig.c:621–623`). The intersection at `sign.c:109` (`quat_lideal_inter`, `ideal.c:183–193`) computes a Hermite normal form of the lattice (`lattice.c:138`) that eliminates with `ibz_xgcd_with_u_not_0` (`hnf/hnf.c:154,164`), which calls GMP's `mpz_gcdext` (`hnf/ibz_division.c:11`). GMP's inversion and extended Euclid branch and loop on their operands.

The specification lists among its features that signing "can be performed in constant time" (physical p. 60). The cited inversion and Hermite normal form are not constant-time in the submitted code. No timing was measured and no key material was recovered. The inversion has a local repair, but the Hermite normal form over secret ideals does not: a constant-time version over fixed-width integers is a moderate rewrite, which sets the rating.

Fix: Compute the Hermite normal forms of secret-ideal lattices with constant-time fixed-width arithmetic, and replace the inversion modulo 2^f with a fixed-iteration 2-adic Newton inverse.

### Reproducing

```sh
sh sign-27/reproduce_secret_norm_inverse.sh
```

This is a source witness. It checks the cited calls, including the Hermite normal form, in all eight trees and prints them; no timing is measured.

## sign-27-11: Replacing the last small-degree step of the auxiliary isogeny gives another valid signature

Severity: High
Status: Confirmed
Layer: Design
Affected: SQIsignTriangle Levels 1, 2, 5 and 6, reference and optimized implementations (`sign.c` and `verify.c` are byte-identical in all eight trees), and Algorithm 4.3 of the specification
Discovery: Non-trivial
Exploitation: Public transformation of a signature into up to ℓ further same-message signatures in O(ℓ) ℓ-isogeny evaluations when a prime ℓ divides the auxiliary degree; 59 of 200 honest Level-1 signatures had ℓ = 3; no fresh-message forgery
Credit: Dustin Ray (Anchorage Digital), following an observation by Luca De Feo; application to SQIsignTriangle and witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-12
Original source: [Ray, *Auxiliary Isogeny Freedom in SQIsign's Two-Dimensional Representation*, ePrint 2026/1305](https://eprint.iacr.org/2026/1305), §6, Proposition 6.1

A signature carries E_aux and the images P_aux, Q_aux under an auxiliary isogeny φ_aux: E_com → E_aux of degree 2^e_rsp − q (Algorithm 4.2, physical p. 39; `sign.c:94–95`). E_aux is not hashed; it enters verification only through the kernel ⟨([q]P_pk, P_aux), ([q]Q_pk, Q_aux)⟩ (Algorithm 4.3, p. 40; `verify.c:56–72`), and by Kani's lemma any auxiliary isogeny of that degree gives a codomain containing E_com. If a prime ℓ divides 2^e_rsp − q, then φ_aux = ρ̂ ∘ τ for an ℓ-isogeny ρ from E_aux. Anyone can try each ρ, recover τ = ℓ^-1·ρ ∘ φ_aux on the torsion images and compose it with another ℓ-isogeny ρ′, which gives an auxiliary isogeny ρ′ ∘ τ of the same degree to a new curve E″.

With the harness Makefile flags we took the first signature with 3 | 2^e_rsp − q at each level, re-encoded the 4 × 3 candidates (ρ, ρ′) with the submitted `new_signature_to_bytes` and verified each in a child process. At all four levels exactly the three candidates of one ρ verified for the original message, on curves with a new j-invariant and all coefficients below 2^e_rsp (175–176 of 204 bytes changed at Level 1); the other nine and all changed messages were rejected. 137 of the 200 Level-1 signatures had an odd prime factor ℓ ≤ 47.

The submission claims "strong EUF-CMA security" (physical p. 60), which these same-message signatures violate. Canonical serialisation cannot remove them, since E″ is a different curve, and a degree check cannot detect them, since q and the response are unchanged.

Fix: Withdraw the strong EUF-CMA claim, or require 2^e_rsp − q to be prime (the signer resamples, the verifier tests it), so that no small step can be exchanged.

### Reproducing

```sh
sh sign-27/reproduce_aux_reroute.sh
NGCC_LONG=1 sh sign-27/reproduce_aux_reroute.sh
```

The script checks the cited lines in all eight trees, builds Level 1 with `sign-27/reproduce_aux_reroute.c` and computes the 3-isogenies in `sign-27/reproduce_aux_reroute.py`. It needs GMP and takes about 5 seconds; `NGCC_LONG=1` adds Levels 2, 5 and 6 and the 200-signature tally (about 80 seconds).

## sign-27-12: `common/generic/fips202.c` discards allocation and `pseudoXOF` failures, returning uninitialized-digest signatures, hanging, or crashing

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All 8 SQIsignTriangle trees (Reference_Implementation and Optimized_Implementation across Levels 1, 2, 5 and 6); sig_keygen does not call fips202.c and is unaffected
Discovery: Trivial
Exploitation: Failing contest auxfunc.c:pseudoXOF lets sig_sign return 0 with an uninitialized-heap-derived signature rejected by unfaulted verification (sig_verify rejects); failing candidate-owned malloc in xs_squeeze or calloc in xs_new hangs hash_to_challenge_prime_with_pk_j indefinitely; failing message-sized realloc in xs_absorb crashes with SIGSEGV; no forgery or key exposure occurs
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance; full SIG_AlgorithmInstance end-to-end verification by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #346](https://github.com/ngcc-dev/ngcc-harness/issues/346)

All eight byte-identical copies of `sqisigntriangle/src/common/generic/fips202.c` emulate the incremental SHAKE256 sponge over contest helper `auxfunc.c:pseudoXOF` using `void`-returning helpers that discard both candidate-owned allocator failures and `pseudoXOF` errors: `xs_new` returns `calloc(1, sizeof(xof_state))` unchecked (`fips202.c:80`); `xs_absorb` overwrites `p->buf = realloc(p->buf, ncap)` without checking for `NULL` before `memcpy(p->buf + p->len, in, inlen)` (`:92,95`); and `xs_squeeze` silently returns on `tmp == NULL` (`:109`) and discards the return code of `pseudoXOF(...)` before copying the uninitialized heap buffer `tmp` into `out` (`:114–116`). The sole scheme caller is `hash_to_challenge_prime_with_pk_j` (`sqisigntriangle/src/verification/ref/lvlx/common.c:42–74`), invoked from `sign.c:77` and `verify.c:66,73`, which loops `while (1)` squeezing bytes until either half is a prime `≡ 3 (mod 4)`.

In full `SIG_AlgorithmInstance` end-to-end testing on Reference `SQIsignTriangle_lvl1`, `sig_keygen` makes `0` calls into `fips202.c` and is unaffected, and the unfaulted control signs (`0`), verifies (`0`), and rejects mutated messages (`-1`). Under `pseudoXOF` OOM, `sig_sign` returns `0` after repeated ignored failures (`82` in initial triage; `28` under the witness seed) with a signature computed against an uninitialized-heap-derived challenge that unfaulted `sig_verify` rejects (`-1`), while `sig_verify` under `pseudoXOF` OOM likewise rejects (`-1`, after `34`/`42` failures). Failing candidate-owned `malloc` in `xs_squeeze` or `calloc` in `xs_new` leaves `chl` static and hangs `hash_to_challenge_prime_with_pk_j` indefinitely until terminated by `alarm()` (`SIGALRM`). Failing message-sized `realloc` in `xs_absorb` on a 300-byte message immediately dereferences `NULL` in `memcpy` and terminates with `SIGSEGV`. Although `xs_absorb` includes a message-sized `realloc` and `xs_new`/`xs_squeeze` are candidate-owned allocations, no forgery or key exposure occurs, so the finding is rated Low.

Fix: Record allocation and `pseudoXOF` failures in `xof_state` (preserving `p->buf` when `realloc` returns `NULL`), return an error status from `shake256_inc_*` and `hash_to_challenge_prime_with_pk_j`, and abort `sig_sign` and `sig_verify` cleanly on any failure.

### Reproducing

```sh
sh sign-27/reproduce_fips202_oom.sh
```

The script checks the cited lines in all eight trees, builds Reference `SQIsignTriangle_lvl1` in a temporary directory with `-lgmp -lm`, confirms the unfaulted control and zero `fips202.c` calls in `sig_keygen`, and reproduces the `pseudoXOF` OOM invalid-signature return, `xs_squeeze`/`xs_new` infinite hangs under a 2-second alarm, and `xs_absorb` `SIGSEGV` in child processes. It exits 77 if `-lgmp` is unavailable.

## sign-27-13: Unverified subexponential quantum EndRing proposal directly prices SQIsignTriangle's exact lvl5 prime and matches all four primes' Theorem D form

Severity: Low
Status: Lead
Layer: Design
Affected: All four SQIsignTriangle parameter sets — `lvl1` (`5·2^248 − 1`, `250.32` bits), `lvl2` (`9·2^309 − 1`, `312.17` bits), `lvl5` (`27·2^500 − 1`, `504.75` bits) and `lvl6` (`113·2^1016 − 1`, `1022.82` bits)
Discovery: Moderate
Exploitation: Unverified preprint lead; concrete Estimate B figures rest on an unproved, idealized G-cost circuit under Rankin–Selberg GRH, and no key recovery has been run
Credit: Anthropic (underlying unverified preprint `hexagon:2612.05516v1`); SQIsignTriangle parameter-set mapping by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Reference: [Anthropic, *A subexponential quantum algorithm for the supersingular endomorphism ring problem*, `hexagon:2612.05516v1` (December 2026)](https://hexagonmath.org/2612.05516v1); see [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html) for the shared evaluation of the preprint's unverified status, Rankin–Selberg GRH / external dependencies, non-rigorous Estimate B caveats, and idealized G-cost model.

This entry assesses only the parameter-set impact of `hexagon:2612.05516v1` on SQIsignTriangle, separate from the peer-verified classical `p^(1/3)` lead in `sign-27-2` and the confirmed forgeries in `sign-27-3` and `sign-27-5`. Unlike the other four NGCC isogeny candidates, all four submitted SQIsignTriangle primes satisfy Theorem D's exact "at moduli" form `p = c_0·2^f − 1` with small odd `c_0` and `p` a quadratic residue modulo 3 or 7:

- **`lvl5` (`p = 27·2^500 − 1`, `504.75` bits, `p ≡ 2 mod 7`, claimed `λ = 256` / 128 quantum):** This is literally the exact 505-bit prime evaluated in Table 1 and Estimate B of `hexagon:2612.05516v1`, which estimates `2^(83±5)` logical gates on `2^51` qubits at unbounded depth (`2^91` gates on `2^58` qubits, DW-cost `2^122` at depth `2^64`) — well below a 128-bit quantum target.
- **`lvl6` (`p = 113·2^1016 − 1`, `1022.82` bits, `p ≡ 1 mod 3`, claimed `λ = 512` / 256 quantum):** Sits directly at §15.2's 1024-bit extrapolation (`2^106` gates at unbounded depth), far below a 256-bit quantum target.
- **`lvl1` (`p = 5·2^248 − 1`, `250.32` bits, `p ≡ 1 mod 3`, `λ = 128`) and `lvl2` (`p = 9·2^309 − 1`, `312.17` bits, `p ≡ 1 mod 7`, `λ = 160` / 80 quantum):** Both are smaller than Estimate B's 326-bit prime (`2^(73±5)` gates on `2^42` qubits at unbounded depth; `2^74` gates and DW-cost `2^106` at depth `2^64`).

### Reproducing

Compare Table 8 (§7.2) of `sign-27-spec.pdf` against Table 1, Theorem D and §15.2 of `hexagon:2612.05516v1` and [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html), verifying that all four primes have the form `c_0·2^f − 1` and are squares modulo 3 or 7 (`5·2^248−1 ≡ 1 mod 3`, `9·2^309−1 ≡ 1 mod 7`, `27·2^500−1 ≡ 2 mod 7`, `113·2^1016−1 ≡ 1 mod 3`).

## sign-27-14: The Level 5 optimized broadwell field squaring gf27500_square drops five end-of-row carries, returning wrong square roots

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SQIsignTriangle Optimized_Implementation Level 5 (broadwell field backend `gf27500_square`, `fp_sqrt`, `fp2_sqrt`); the unsubmitted Level 3 header (`gf65376.h`) carries three analogous dropped carries; Levels 1, 2 and 6 and all four Reference_Implementation trees are unaffected
Discovery: Moderate
Exploitation: Wrong-result optimized field arithmetic causing `fp_sqrt` and `fp2_sqrt` to return wrong roots at Level 5 (`35/49,943` small positive squares `< 100,000`, `483/483` negative squares `-1..-1000`, `33/1,000` `fp2_sqrt(0+ki)` including `0+3i` and `0-3i`); no keygen, signing or verification failure trigger, forgery or key recovery is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #385](https://github.com/ngcc-dev/ngcc-harness/issues/385)

All four `Optimized_Implementation` trees (`lvl1`, `lvl2`, `lvl5`, `lvl6`) set `SQISIGN_BUILD_TYPE broadwell` in their wrapper `CMakeLists.txt` (selecting `SQISIGN_GF_IMPL_BROADWELL`), whereas all four `Reference_Implementation` trees set `ref`. In the upstream SQIsign `nist-v2` broadwell header `src/gf/broadwell/lvl5/include/gf27500.h`, `gf27500_square` (`:1068–1285`) terminates five off-diagonal accumulation rows with `(void)inner_gf27500_adc(cc, eK, 0, &eK)` at lines `1123` (`e13`), `1138` (`e12`), `1150` (`e11`), `1159` (`e10`) and `1165` (`e9`), discarding the outgoing carry instead of propagating it to `e14`.

`gf27500_square` is invoked 503 times per call to `gf27500_sqrt` (`gf27500.c:636, 638, 640, 652`), which implements `fp_sqrt` (`lvl5/fp.c:13`, discarding the verification flag) and underlies `fp2_sqrt` (`lvlx/fp2.c:93`), reached from `basis.c:18, 71`, `xisog.c:35`, and `theta_isogenies.c:751, 753, 835–837`. Under both GCC 15.2 and Clang 21.1.8 (`-O3 -std=c11 -funroll-loops -DNDEBUG`), `fp_sqrt(9)` and `fp_sqrt(-7)` return wrong roots, `35/49,943` small positive squares `< 100,000` fail, `483/483` negative squares `-1..-1000` fail, and `33/1,000` calls to `fp2_sqrt(0 + ki)` (`1 <= k <= 1000`) fail (including `0 + 3i` and `0 - 3i`). Reference `lvl5` and a 5-carry-patched broadwell copy return `0` wrong roots across all checks. The unsubmitted Level 3 header `lvl3/include/gf65376.h:896, 904, 909` carries three analogous dropped carries (`4/50,073` positive squares `< 100,000`, `490/490` negative squares `-1..-1000`), while `lvl1`, `lvl2` and `lvl6` `*_square` routines are clean. No keygen, signing or verification failure trigger is known at Level 5.

Fix: Propagate all five end-of-row carries to `e14` in `gf27500_square` (or call assembly `fp_sqr` from `gf27500_sqrt`), and apply the same propagation to the three rows in `gf65376.h`.

### Reproducing

```sh
sh sign-27/reproduce_broadwell_field_carries.sh
```

The script checks the broadwell build configuration (when wrapper `CMakeLists.txt` files are present) and exact buggy header lines, then compiles standalone C drivers directly with `gcc -O3 -std=c11 -funroll-loops -DNDEBUG` (no CMake or GMP required) to verify the Level 5 `fp_sqrt`/`fp2_sqrt` wrong-root counts against both Reference and 5-carry-patched broadwell controls (together with the `sign-27-15` `*_mul_small` checks). It requires x86_64 with BMI2/ADX and runs in about 9 seconds.

## sign-27-15: The Level 1 and Level 5 optimized broadwell mul_small routines reuse a stale carry, diverging from reference on Level 1 basis hints

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: SQIsignTriangle Optimized_Implementation Level 1 (`gf5248_mul_small`) and Level 5 (`gf27500_mul_small`), which both build the broadwell field backend; the unsubmitted Level 3 header (`gf65376.h`) carries the same defect; Level 2, Level 6 and all four Reference_Implementation trees are unaffected
Discovery: Moderate
Exploitation: Wrong-result optimized field arithmetic adding `+R^{-1} mod p` after `fp_encode` on canonical `fp_decode` inputs (at Level 1 from `x >= 52` on reduced `< p_1` inputs and `x = 51` via `gf5248_decode`'s partial reduction; at Level 5 from `x >= 152`), causing the internal helper `ec_curve_to_basis_2f_from_hint` at Level 1 to diverge from the reference backend on handpicked canonical decoded curve values with `hint_P` in `{51..127} \ {64}`; no valid generated hint, forgery, key recovery or end-to-end signature failure is shown
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance; compiled C verification, Level 1 broadwell backend audit and internal basis.c divergence witness by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-24
Original source: [GitHub issue #387](https://github.com/ngcc-dev/ngcc-harness/issues/387)

All four `Optimized_Implementation` trees (`lvl1`, `lvl2`, `lvl5`, `lvl6`) set `SQISIGN_BUILD_TYPE broadwell` in their wrapper `CMakeLists.txt` (including Level 1, which #387 left unchecked), whereas all four `Reference_Implementation` trees set `ref`. In the upstream SQIsign `nist-v2` broadwell headers, `gf5248_mul_small` (`src/gf/broadwell/lvl1/include/gf5248.h:475`), `gf27500_mul_small` (`lvl5/include/gf27500.h:557`) and the unsubmitted `gf65376_mul_small` (`lvl3/include/gf65376.h:501`) begin their fold-back addition chain with the stale carry `cc` that was already added into `d4`, `d8` or `d6`, whereas `lvl2/include/gf9309.h:224` and `lvl6/include/gf1131016.h:477` start from `0`.

Whenever `cc = 1`, the Montgomery-form output is `+1` too large, decoding via `fp_encode` to `A·x + R^{-1} mod p` (`R_1 = 2^256`, `R_5 = 2^512`). Compiled C tests on shipped broadwell (GCC 15.2 and Clang 21.1.8, `-O3 -std=c11 -funroll-loops -DNDEBUG`) confirm `+R_1^{-1}` errors on canonical `fp_decode` inputs at Level 1 from `x >= 52` for reduced `< p_1` Montgomery inputs (`x = 52, 127` yield `+R_1^{-1}`; `x = 51` is clean on reduced `< p_1` inputs, though `gf5248_decode`'s partial reduction `< p_1 + 2^244` also allows a canonical `x = 51` trigger, while `x <= 50` is strictly clean for all `fp_decode` inputs) and from `x >= 152` at Level 5 (`x = 151` strictly clean; `x = 152` and `x = 0x7fffffff` yield `+R_5^{-1}`), with Reference and fold-from-0 patched controls exact.

Callers (`fp2x.h:22–25`, `basis.c:246, 372`) pass `start = 128` (a power of 2, never setting `cc`) and 7-bit `hint_P in 1..127`: thus Level 5 canonical inputs are unreached by current callers (`127 < 152`), **but Level 1 `basis.c:372` reaches `hint_P in {51..127} \ {64}`** (`{52..127} \ {64}` even for reduced `< p_1` Montgomery values, plus `51` via `gf5248_decode`'s partial reduction). On unmodified Level 1 broadwell versus reference code, calling the internal helper `ec_curve_to_basis_2f_from_hint` directly with handpicked canonical decoded curve values and hints (`E.A = (L1_CANON_x52, 1)` with `hint_P = 52`, `E.A = (L1_CANON_x127, 2)` with `hint_P = 127`, and `E.A = (L1_CANON_x51, 9)` with `hint_P = 51`) produces an internal Opt-versus-Ref divergence, while controls (`hint_P = 50` and `hint_P = 64`) agree and a fold-from-0 patched broadwell build matches reference bit-for-bit across all cases; this witness does not establish a valid generated hint or an end-to-end keygen, signing or verification failure.

Fix: Initialize the fold-back carry-in to `0` in `gf5248_mul_small`, `gf27500_mul_small` and `gf65376_mul_small`, matching the Level 2 and Level 6 headers.

### Reproducing

```sh
sh sign-27/reproduce_broadwell_field_carries.sh
```

The script checks the broadwell build configuration and exact header lines, then compiles standalone C drivers directly with `gcc -O3 -std=c11 -funroll-loops -DNDEBUG` to verify the Level 1 and Level 5 `*_mul_small` `+R^{-1}` errors and the Level 1 internal `ec_curve_to_basis_2f_from_hint` divergence against both Reference and fold-from-0 patched broadwell controls (together with `sign-27-14`). It requires x86_64 with BMI2/ADX and runs in about 9 seconds.

## sign-27-16: Bundled system-RNG signing targets double-clear `tmp` and `low` when OS randomness fails

Severity: Low
Status: Probable
Layer: Implementation
Affected: The bundled normal `sqisign_*` / `sqisign_*_nistapi` library targets linked to `sqisign_common_sys` (`-DRANDOMBYTES_SYSTEM`) in all eight Reference and Optimized SQIsignTriangle trees (and `SIG_AlgorithmInstance.c:47–51` if provisional `drng.c` is replaced by a fallible RNG); in the ICCS KAT executable (`KAT_SIG.c` + `SIG_AlgorithmInstance.c` + `drng.c`), `SIG_AlgorithmInstance.c` defines a strong `randombytes()` override forwarding to `get_random_number(&drng_algorithm, x, xlen * 8)` ahead of `sqisign_common_test`'s `randombytes_ctrdrbg.c`
Discovery: Moderate
Exploitation: If `randombytes` returns nonzero during signing (from `randombytes_system.c:411–418` in the normal `sqisign_common_sys` targets, or from a fallible `get_random_number` behind `SIG_AlgorithmInstance.c:50`), the error path through `ibz_rand_interval_bits` clears `tmp` and `low` once before `goto err` and again at `err`, invoking undefined behavior with a plausible crash/double-free consequence; no OS failure or resulting crash was reproduced, and no forgery or key recovery is claimed
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2027-01-01
Original source: [GitHub issue #602](https://github.com/ngcc-dev/ngcc-harness/issues/602)

In the ICCS wrapper executable (`KAT_SIG.c` + `SIG_AlgorithmInstance.c` + `drng.c`), `SIG_AlgorithmInstance.c:47–51` defines a strong `randombytes()` symbol forwarding directly to `get_random_number(&drng_algorithm, x, xlen * 8)`, taking link precedence over `sqisign_*_test_nistapi` / `sqisign_common_test`'s `randombytes_ctrdrbg.c` (`RANDOMBYTES_C`). Meanwhile, the bundled `src/CMakeLists.txt` and `src/common/ref/CMakeLists.txt` also build the normal `sqisign_*` and `sqisign_*_nistapi` library targets linked to `sqisign_common_sys` (`-DRANDOMBYTES_SYSTEM`), whereas `sqisign_*_test` and `sqisign_*_test_nistapi` link `sqisign_common_test`. Neither the ICCS KAT executable's `drng.c` setup nor `sqisign_common_test`'s zero-returning CTR-DRBG makes the `randombytes` failure path unreachable in the normal submitted system-RNG targets (and through `SIG_AlgorithmInstance.c:50`, a fallible replacement for provisional `drng.c` would likewise propagate a nonzero status).

In the normal target, `randombytes_system.c:411–418` returns the OS status. The signing route reaches `ibz_rand_interval` through `sqisign.c` → `signature/ref/lvlx/sign.c` → `id2iso/ref/lvlx/dim2id2iso.c` → `quaternion/ref/generic/qlapoti.c`. `intbig.c:454–458` propagates a nonzero RNG status to `err`; `ibz_rand_interval_bits` then executes `mpz_clear(tmp); mpz_clear(low);` at `:565–566`, branches to `err` at `:567–568`, and clears both again at `:572–573`. This is a source-confirmed duplicate-clear error path, but `Status: Probable` because no actual OS RNG failure was injected and no resulting crash was observed. The separate sampling-offset observation in #602 has no demonstrated security or interoperability effect and is not part of this finding.

Fix: Clear `tmp` and `low` exactly once on every exit, and check/propagate `ibz_rand_interval_bits` and downstream return values instead of continuing after an RNG failure.

### Reproducing

```sh
python3 -B sign-27/reproduce_system_rng_double_clear.py
```

The stdlib-only source witness checks `SIG_AlgorithmInstance.c`, `randombytes_system.c`, `randombytes_ctrdrbg.c`, the signing call path, and both duplicate clears across all eight trees (plus the distinct normal/system and test/CTR-DRBG CMake targets when `CMakeLists.txt` files are present). It does not inject an OS RNG failure or claim a reproduced crash.
