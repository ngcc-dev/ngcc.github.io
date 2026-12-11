<!-- synchronized report: sign-27/report.md -->
Candidate: SQIsignTriangle
Family: Isogeny/quaternion signature
Archive: [SQIsignTriangle.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/SQIsignTriangle.zip) (SHA-256: `f4afa484e450e2adf4b5f9c867fb199d0d0e22d66a3eafbc8c4738744fb62c58`)

## sign-27-1: Malformed signatures abort or hang the verifier

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: All four parameter sets, reference and optimized implementations; the abort needs assertions, the hang occurs in the submitted Release build
Discovery: Trivial
Exploitation: One unauthenticated signature aborts a verifier built with assertions or keeps the submitted release verifier in an endless loop; no forgery or key recovery shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; singular-curve and release-build extension by Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-09-23
Follow-up source: [GitHub issue #71](https://github.com/ngcc-dev/ngcc-harness/issues/71)

The verifier decodes the whole signature, including the auxiliary basis, before `new_protocols_verify` checks anything (`sqisign.c:75–78`, `encode_verification.c:284–297`). `compressed_aux_basis_from_bytes` checks two decoded values only with `assert`. One is the response exponent `e_rsp` (`encode_verification.c:216`). The other is the auxiliary curve coefficient `E_aux_A` (lines 219–220), which `ec_curve_verify_A` rejects only when it is 2 or −2, the singular Montgomery curves (`ec.c:168–181`). An all-zero signature fails the first assertion and `E_aux_A = ±2` fails the second, so a verifier built with assertions, such as the harness build, calls `abort()`.

The submitted `build.sh` and `CMakeLists.txt` select CMake's Release type, which compiles every source with `-O3 -DNDEBUG`. That build rejects the all-zero signature. With `E_aux_A = ±2`, however, decoding continues into `ec_curve_to_basis_2f_to_hint` (`basis.c:292–335`). Since ±2 lies in F_p, it is a square in F_{p^2}, so `find_nqr_factor` (`basis.c:172–233`) searches for z = 1 + ib with A^2(z−1) − z^2 a non-square. For A^2 = 4, this value is −(z−2)^2 = (i(z−2))^2, a square for every b, so the loop at lines 189–217 never ends.

We built copies of all eight trees with their own CMake files. Honest signatures verified within 1.3 s, and a changed message was rejected. The same signatures with `E_aux_A` set to 2 or −2 were still running when stopped after 20–60 s, and after 300 s at level 6, where the honest call took 0.92 s. A debugger placed the loop in `find_nqr_factor`. With assertions, all eight trees aborted at line 220. A single signature thus terminates the verifier or occupies a core indefinitely.

Fix: Return an error from signature decoding for an out-of-range `e_rsp` or a singular `E_aux_A`, and bound the search loop.

### Reproducing

```sh
make -C sign-27 lib/libSQIsignTriangle_lvl1.so
make -C security ngcc_security
security/ngcc_security sign-27/lib/libSQIsignTriangle_lvl1.so sig-zero
sh sign-27/reproduce_singular_aux_curve.sh
```

The third command intentionally aborts with `encode_verification.c:216` and exit status 134; `make -C sign-27 test-SQIsignTriangle_lvl1` is the honest control. The script builds a copy of the level-1 reference tree with its CMake files, once as Release and once with assertions, and links a driver in place of `KAT_SIG.c`. It requires the honest and changed-message results, `-DNDEBUG` in the Release compile commands, the abort at line 220, and a Release call still running after 10 s. It takes about 45 seconds. `NGCC_LONG=1` covers all eight trees in about 6.5 minutes.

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
