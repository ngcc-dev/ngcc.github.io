<!-- synchronized report: kem-29/report.md -->
Candidate: Polar-KEM
Family: Lattice (polar-code-defined)
Archive: [Polar-KEM.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Polar-KEM.zip) (SHA-256: `3ae9d4f1a717fb473e76447014d585cd5d14fe38728f02b1a044cc6a2d03e16d`)

## kem-29-1: The submission ships a complete public-key-only break

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: Reference implementation, all three parameter sets
Discovery: Trivial
Exploitation: Trivial
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; independent confirmation by LittleQ
Date: 2026-09-21
Original source: [LittleQ's original PKC Forum post on the independent confirmation](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AK5EF3YMTS3ND3WAA4DH3VYX5OHQLFGT/)

The submission's own shipped functions provide the complete attack. `polarkem_recover_message(pk, ct, mu)` and `polarkem_derive_valid_secret(mu, ct, ss)` are declared in `polarkem_ct.h` and implemented in the submitted reference source. They recover the encapsulated message and derive the exact shared secret using only public inputs.

The frozen specification does not have this defect: it defines the public key as the disguised basis `B_pk = O * B_red`, keeps the orthogonal transformation `O` in the secret key, and requires decapsulation to apply `O^-1` before decoding. The submitted implementation does not implement that construction. Instead, `polarkem_recover_message` expands a signed permutation from the seed at `pk + POLARKEM_PK_SEED_OFFSET`, making the implementation's decoding transform public. Secret-key material is consulted only to derive the fallback secret for invalid ciphertexts.

Independent execution against the three built libraries called `polarkem_recover_message(pk, ct, mu)` followed by `polarkem_derive_valid_secret(mu, ct, ss)`. The result exactly matched the encapsulator's 16-, 32-, and 64-byte secrets for PolarKEM-128, PolarKEM-256, and PolarKEM-512 without supplying any secret-key bytes.

Anyone observing a public key and ciphertext can therefore recover the session key by calling code shipped by the candidate. This is a total break of the submitted implementation at every level, but it is not an attack on the secret-isometry construction described by the specification.

### Follow-up Analysis

LittleQ's [2026-09-22 PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/AK5EF3YMTS3ND3WAA4DH3VYX5OHQLFGT/) independently reports 60/60 matching shared secrets across reference and optimized builds of all three parameter sets. Inspection of the optimized sources confirms that their recovery path also reads its transform seed from the public key.

### Reproducing

Build the candidate and the reproducer, then run:

```sh
make -C api harness && make -C tools && make -C kem-29
python3 kem-29/reproduce_public_recovery.py
```

`tools/reproduce.sh` runs this together with the other supported runtime
witnesses and their controls. See `tools/README.md`.

## kem-29-2: The specified aligned basis directly exposes the secret isometry

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Polar-KEM core construction, all specified parameter sets
Discovery: Moderate
Exploitation: Polynomial-time exact linear algebra; 0.235 seconds at 128 and 1.169 seconds at 256 in the published experiments
Credit: Yuyang Xiao, Long Chen, and Zhenfeng Zhang
Date: 2026-09-27
Reference: [Xiao, Chen, and Zhang, “Structural Cryptanalysis of Polar-KEM,” ePrint 2026/2211](https://eprint.iacr.org/2026/2211)

Algorithm 1 constructs a polar-code lattice basis from public parameters, reduces it as `B_red=LLL(B)`, and publishes the aligned matrix `B_pk=O*B_red`, where `O` is the secret isometry. It specifies no private randomness before sampling `O`. The reduction parameters and tie handling are not fully fixed; candidate reduced bases can be checked against the public Gram matrix `B_pkᵀB_pk=B_redᵀB_red`. With the corresponding `B_red`, an attacker computes

`O = B_pk * B_red^-1`.

Unlike the general lattice-isomorphism problem, there is no unknown unimodular change of basis: the public matrix exposes the image of every vector in a known complete basis. The paper verifies exact recovery at full 128- and 256-bit dimensions using rational linear algebra. The identity applies to every defined parameter set and recovers the core decapsulation key; a Fujisaki–Okamoto transform cannot hide a secret key that is already a polynomial-time function of the public key.

Section 6.1.1 says the public basis can be represented in Hermite Normal Form. Publishing a canonical HNF instead of the aligned matrix could hide the column correspondence, but that passage conflicts with Algorithm 1's explicit `pk=B_pk=O*B_red`; it does not define an HNF conversion in key generation. Moreover, HNF is defined for integer lattice bases, while Algorithm 1 samples a real orthogonal matrix.

The submitted implementation has a separate, simpler public recovery function and does not faithfully implement Algorithm 1. This finding instead breaks the construction written in the specification.

### Reproducing

```sh
python3 kem-29/reproduce_spec_alignment.py
```

The script extracts text from the archived PDF and checks that Algorithm 1 contains the four relevant assignments. It does not run full-size basis recovery; those experiments and timings are reported in the cited ePrint.

## kem-29-3: Decoding radii contradict the specified error and lattice geometry

Severity: High
Status: Confirmed
Layer: Design
Affected: Polar-KEM specification, all three parameter sets; PolarKEM-128 has the direct near-certain honest-failure result
Discovery: Moderate
Exploitation: The specified PolarKEM-128 radius rejects an honest error with probability 0.9965184962; no confidentiality attack is claimed here
Credit: Zhenyu Xiong and Mingsheng Wang
Date: 2026-09-27
Reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §5](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

Table 1 specifies `(N,rho)=(512,15),(1024,31),(2048,63)` and claims decryption-failure probabilities below `2^-128`, `2^-256`, and `2^-512`. The specified ternary error has `Pr[e_i != 0]=1/2`, so `||e||^2` has the distribution `Bin(N,1/2)`. For PolarKEM-128 the radius test therefore rejects with

`Pr[||e|| > 15] = Pr[Bin(512,1/2) > 225] = 0.996518496182011`,

rather than with probability below `2^-128`.

The minimum-distance justification is independently inconsistent. Definition 2.9 includes the unscaled code `C_0` in the polar lattice, and Lemma 2.10 includes `d(C_0)` in the minimum-distance expression. The specified rate progression gives `R_0=1`, hence `C_0=F_2^N`; its unit vectors are lattice vectors and the lattice has `lambda_1=1`. Section 4.5.3 instead drops every code term and asserts `d(Lambda)^2 >= 4^L`. Appendix D also prints the false inequalities `4^5=1024 > 3844` and `4^6=4096 > 15876` for the 256- and 512-bit sets. The submitted failure bounds and unique-decoding premise therefore cannot hold simultaneously. The rectified C implementation instantiates a materially different, level-0-only object and does not repair the normative analysis.

Define one coherent nested code chain, compute its actual minimum distance and decoding region, then choose the error distribution and radius from an exact tail bound and re-establish correctness before making a CCA claim.

### Reproducing

```sh
python3 kem-29/reproduce_spec_defects.py
```

The standard-library-only script checks the normative constants and statements, evaluates the exact binomial tail, and verifies the two printed arithmetic inequalities.

## kem-29-4: Norm-only validation gives one-query ciphertext aliases

Severity: Critical
Status: Confirmed
Layer: Design
Affected: Polar-KEM specification, all three parameter sets
Discovery: Trivial
Exploitation: One decapsulation query on a byte-distinct unit perturbation of the challenge ciphertext
Credit: Zhenyu Xiong and Mingsheng Wang
Date: 2026-09-27
Reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-29 revision, §5](https://eprint.iacr.org/archive/2026/2232/1790653241.pdf)

Algorithms 6 and 7 derive the valid key only as `K=Extract(m)`. Decapsulation recovers `m_hat`, forms `e_hat=c-Embed(m_hat,pk)`, and accepts whenever `||e_hat||<=rho`; it neither reconstructs the coins from `mu` nor compares a re-encryption, and the valid key does not bind the ciphertext.

Given a challenge `c=Embed(m,pk)+e`, perturb one coordinate by a uniformly random sign to obtain the distinct ciphertext `c'=c+/-u_i`. Whenever the decoder returns the same `m` and the perturbed residual remains inside the decoding ball, Algorithm 7 returns the challenge key `Extract(m)`.

This conclusion does not rely on the specification's inconsistent minimum-distance argument. A signed unit perturbation leaves the changed error coefficient in the specified alphabet `{-1,0,1}` with probability `3/4`; on those outcomes, the perturbed-error distribution has point probability at most twice that of an honest error. Consequently, if the claimed honest decoding-failure probability is `delta`, decoding the perturbation to a different message costs at most `2*delta`. Including the public norm test gives alias probabilities of at least `0.0024956-2^-127`, `0.75-2^-255`, and `0.75-2^-511` for PolarKEM-128, -256, and -512. Thus either these aliases occur with the stated non-negligible probability, or the claimed correctness bound is already false.

One legal CCA query and comparison with the challenge key distinguishes real from random, directly violating the claimed IND-CCA2 security. The attack is unchanged when placeholder hash/XOF functions are replaced by ideal primitives.

Reconstruct the complete encapsulation randomness and compare the received ciphertext byte-for-byte with a canonical re-encryption; derive the valid key from the seed or message together with hashes of the public key and ciphertext.

### Reproducing

```sh
python3 kem-29/reproduce_spec_defects.py
```

The script computes the exact safe-alias probabilities and verifies Algorithm 7's norm-only acceptance and valid-key derivation. This is a mathematical certificate against the specification, not a run against its materially different rectified implementation.

## kem-29-5: Decapsulation returns explicit error code -1 on implicit rejection across all six implementations

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: PolarKEM-128, -256 and -512; reference and optimized implementations (all six submitted trees under `Submission_Package/Implementations/{Reference,Optimized}_Implementation/PolarKEM-{128,256,512}`)
Discovery: Trivial
Exploitation: Ciphertext-validity oracle via the public `kem_dec` return value; no standalone IND-CCA break demonstrated (all six submitted trees already suffer a complete public-key-only recovery in `kem-29-1`)
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #482](https://github.com/ngcc-dev/ngcc-harness/issues/482)

The Polar-KEM specification (`kem-29-spec.pdf`) normatively mandates Fujisaki–Okamoto implicit rejection with no explicit error output across five sections: §4.9 Algorithm 7 (PDF p. 17 / printed p. 15: if the ciphertext fails validation, decapsulation "does not return `⊥`" and instead returns `K ← KDF(s‖c)`), §4.10 (PDF pp. 17–18 / printed pp. 15–16: decapsulation must not branch on ciphertext validity and selects the output via `CTSelect`), §5.7 (PDF p. 21 / printed p. 19: "The decapsulation never returns an explicit error; valid and invalid ciphertexts produce indistinguishable pseudorandom outputs"), §7.2.2 (PDF pp. 25–26 / printed pp. 23–24: decoding failure is handled internally via implicit rejection), and Appendix C.2.1 (PDF p. 33 / printed p. 31: explicit rejection `⊥` is rejected in favor of implicit rejection).

All six submitted implementations compute the constant-time selected rejection secret and then expose the validity decision through the public return code:

- In all three reference trees (`Reference_Implementation/PolarKEM-{128,256,512}`), `polarkem_core.h:14` defines `POLARKEM_ERROR_CIPHERTEXT (-1)`, and `polarkem_core.c:108–119` selects `ss` with a bitmask and then sets `status = valid != 0u ? POLARKEM_SUCCESS : POLARKEM_ERROR_CIPHERTEXT;` (`:114`).
- In all three optimized trees (`Optimized_Implementation/PolarKEM-{128,256,512}`), `polarkem_core.c:322–337` selects `ss` with a bitmask and then returns `valid != 0 ? 0 : -1;` (`:337`).
- In all six `KEM_AlgorithmInstance.c` wrappers (`:170–177`), `kem_dec` treats both `KEM_SUCCESS` (`0`) and `KEM_ERR_CIPHERTEXT_INVALID` (`-1`, defined at `KEM_AlgorithmInstance.h:23`) as writing `*ss_len_bytes = kem_get_ss_len_bytes()`, and returns `status` unchanged to the caller. While `KEM_AlgorithmInstance.h:84–88` documents `-1` for a rejected ciphertext (following the ICCS API template convention, as also seen in `kem-03-7`, `kem-14-2`, `kem-16-4` and `kem-26-11`), that behavior directly contradicts the frozen specification.

In live builds at the shipped makefile flags (`-O2 -std=c99 -Wall -Wextra -Wpedantic -Werror`, verified under GCC across all six trees and also under Clang during audit), valid ciphertexts returned `rc = 0` with `*ss_len_bytes == SS_BYTES` and `ss_dec == ss_enc`. Flipping bit 0 of the header (`ct[0]`), payload (`ct[16]`), or tail (`ct[ct_len - 1]`) returned `rc = -1` on all six trees while setting `*ss_len_bytes == SS_BYTES` and writing deterministic, pairwise distinct, non-zero pseudorandom rejection secrets that matched bit-for-bit between Reference and Optimized at all three security levels. Explicit-rejection FO transforms can be IND-CCA secure on their own, so returning `-1` is not a standalone IND-CCA break (hence Low, matching `kem-03-7` and `kem-16-4`); independently, all six submitted implementations remain completely broken by `kem-29-1`.

Fix: Return `POLARKEM_SUCCESS` (`0`) after constant-time secret selection in both `Reference_Implementation/PolarKEM-*/polarkem_core.c:114` and `Optimized_Implementation/PolarKEM-*/polarkem_core.c:337`, and update `KEM_AlgorithmInstance.h:84–88` to match `kem-29-spec.pdf` (reserving negative return values for null pointers, invalid lengths, non-canonical keys or primitive failures).

### Reproducing

```sh
sh kem-29/reproduce_explicit_reject_return.sh
```

The script checks the cited source lines and specification passages, builds all six Reference and Optimized trees at shipped strict C99 flags (`-O2 -std=c99 -Wall -Wextra -Wpedantic -Werror`), and verifies `rc = 0` (`ss_dec == ss_enc`) on valid ciphertexts versus `rc = -1` with deterministic, distinct rejection secrets matching bit-for-bit between Reference and Optimized on tampered header, payload and tail ciphertexts. It takes about 4 seconds.

## kem-29-6: Theorems 5.3 and 5.4 carry `[Proven]` labels, but Appendix B omits valid QROM/decisional reductions and Game 2's uniform replacement is statistically unjustified

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Polar-KEM specification §5.3–5.4 (Theorems 5.3 and 5.4, PDF pp. 19–20 / printed pp. 17–18) and Appendix B.1–B.2 (PDF pp. 31–32 / printed pp. 29–30), all three parameter sets
Discovery: Moderate
Exploitation: None beyond the already-filed concrete attacks in `kem-29-1` (implementation public-key recovery) and `kem-29-4` (specified Algorithm 7 IND-CCA2 safe-alias break); this ID records proof defects and demonstrates no additional attack
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #546](https://github.com/ngcc-dev/ngcc-harness/issues/546)

The TeX defines the confidence-tag macros at `polarkem-spec.tex:85–88` and uses `[Proven]` only for Theorem 5.3 (`:849`) and Theorem 5.4 (`:872`), with three `[Heuristic]` uses in the body. Appendix B.1/B.2 is at `:1510–1568` and claims to provide the full proofs.

1. **Theorem 5.4 / Appendix B.2 (`:872–878,1542–1568`) lacks a derived QROM reduction.** The theorem states

   $$\mathsf{Adv}^{\mathrm{IND\text{-}CCA2}}_{\mathrm{Polar\text{-}KEM}}(\mathcal{A}) \le \mathsf{Adv}^{\mathrm{polar\text{-}LIP}}(\mathcal{B}_1) + q_D \cdot \delta + q_H \cdot \mathrm{negl}(\lambda).$$

   `q_H` occurs only at `:873,875`, and `\mathcal{B}_2` is orphaned at `:873`. Appendix B.2's concluding bound at `:1565` drops the explicit RO/QROM term. For polynomial `q_H`, absorbing `q_H · negl(lambda)` into `negl(lambda)` is not independently fatal; the orphaned adversary and uncited Saito/Jiang references are writeup defects, not standalone attacks. The substantive gap is that no valid QROM FO reduction is derived. The simulator maintains and searches a classical random-oracle query list (`:1550–1552`), which does not simulate superposition queries. In the classical ROM, the precise related defect is that an adversary can construct and submit a valid norm-only ciphertext without a prior oracle query: Algorithm 6 derives coins through KDF at `:735–739`, while Algorithm 7 checks only the decoded message, embedding, and error norm at `:750–756`, not that coin derivation. This is the already-filed `kem-29-4` safe-alias issue, not a new attack claimed here.

2. **Theorem 5.3 / Appendix B.1 (`:849–856,1510–1540`) has decision, smoothing, and extraction gaps.**
   - Definition 5.1 defines search-only `polar-LIP`, with output `(O',U)` (`:823–830`), but Game 1 uses it for public-key indistinguishability at `:1520–1522` without a decisional assumption or search-to-decision reduction.
   - Game 2 replaces `c = v + e` by uniform `Z_q^N` at `:1525–1527` solely because the error has sufficient entropy. A Shannon-entropy deficit alone would not prove a statistical-distance bound. A valid **support-size** argument does show that the replacement is statistically unjustified under the specification's message model. With `M = sum_{l=0}^{L-1} K_l`, `K_l = floor(N/2^l)`, at most `2^M` messages and `3^N` ternary error vectors give `|Supp(c)| <= 2^M 3^N`. For uniform `U` on `Z_q^N`, `TV(P,U) >= 1 - |Supp(P)|/q^N`. Table 1 gives `L = 5,5,6` (`:481–484`), and the Construction-D rule gives `K_l` (`:1486–1489`):

     | Parameters | `M` | `N log2 q` | Support-deficit lower bound | Resulting TV lower bound |
     |---|---:|---:|---:|---:|
     | PolarKEM-128 (`N=512`, `q=12289`) | 992 | 6,955.560910 | 5,152.060110 bits | `>= 1 - 2^-5152.060110` |
     | PolarKEM-256 (`N=1024`, `q=12289`) | 1,984 | 13,911.121820 | 10,304.120220 bits | `>= 1 - 2^-10304.120220` |
     | PolarKEM-512 (`N=2048`, `q=18433`) | 4,032 | 29,020.166698 | 21,742.163497 bits | `>= 1 - 2^-21742.163497` |

     These are support bounds, not Shannon-entropy inferences. They do not provide an efficient IND-CPA attack, but they contradict an unqualified negligible statistical-distance assertion.
   - Game 3 invokes strong extraction at `:1530–1532`, while `Extract(m) = SHA3-256(m || "PolarKEM-v1")` is deterministic and unseeded (`:697–701`), unlike the independent-seed strong extractor in Definition 2.17.

`Medium / Proof gap / Design` remains appropriate for these candidate-specific proof failures; no new attack or Critical consequence follows from this ID.

Fix: Remove the `[Proven]` labels or supply an explicit decisional hardness/smoothing assumption, a complete FO-with-implicit-rejection QROM reduction with query accounting, and a correctly modeled seeded extractor or random-oracle argument. Correct the Algorithm 6/7 coin-derivation check separately under `kem-29-4`.

### Reproducing

```sh
python3 -B kem-29/reproduce_qrom_proof_gaps.py
```

The standalone script audits the archived TeX (with Markdown fallback), verifies the confidence tags, orphaned `q_H`/`B_2`, classical query-list text, uncited references, search-only `polar-LIP`, and unseeded extraction, and computes the exact support-size/TV bounds above. It prints a proof-gap result, not an attack witness.
