<!-- synchronized report: sign-16/report.md -->
Candidate: Octarine
Family: Lattice-based signature
Archive: [Octarine.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/Octarine.zip) (SHA-256: `7044d22735d39f902df35dd7d8d77c850cd296c81517e8c19134a2f9d006655a`)

## sign-16-1: The stated hash requirement is too weak for the EUF-CMA target

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Octarine specification, all parameter sets
Discovery: Moderate
Exploitation: Conditional signature transfer at the replacement hash's collision cost; no full-size attack demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-23
Follow-up source: [Mounir IDRASSI's issue #11](https://github.com/ngcc-dev/ngcc-harness/issues/11), [issue #13](https://github.com/ngcc-dev/ngcc-harness/issues/13)

Section 4.2 requires `H` to have only λ/2-bit collision resistance for a λ-bit security level. Both signing and verification reduce the message to `mu = H(tr, message)`; a collision for two messages under the same public `tr` transfers one valid signature to the other. Thus λ/2-bit collision resistance is insufficient to justify λ-bit EUF-CMA security. This is a requirement/proof gap, not a demonstrated forgery against an instantiation using a sufficiently collision-resistant hash.

An ideal replacement with the same specified input/output dimensions does not repair the weak *stated requirement*: the security argument must require collision resistance commensurate with the claimed EUF-CMA level. Attacks on the contest's correctness-only SM3 `pseudoXOF` internals are outside this finding.

Follow-up analysis: [Mounir IDRASSI's GitHub issue #11, 2026-09-23](https://github.com/ngcc-dev/ngcc-harness/issues/11) demonstrates state-collision signature transfer in a reduced-state evaluation model, not a full-size forgery. [Issue #13](https://github.com/ngcc-dev/ngcc-harness/issues/13) concerns correctness-only SM3 secret expansion; neither issue establishes a break of an ideal replacement.

### Reproducing

Inspect §4.2 of `sign-16-spec.pdf` for the λ/2 requirement. In `sign.c` and `hash_domain.h`, both signing and verification bind the message only through `mu`. No full-size collision search was attempted.

## sign-16-2: Polynomial solutions of the relaxed Octarine-512 SIS estimates

Severity: Medium
Status: Proof gap
Layer: Design
Affected: Octarine-512 Appendix A estimator instances, both hash families
Discovery: Moderate
Exploitation: Polynomial time for the relaxed random-matrix problem; no signature forgery
Credit: Mounir IDRASSI <mounir@amcrypto.jp>
Date: 2026-09-23
Original source: [GitHub issue #12](https://github.com/ngcc-dev/ngcc-harness/issues/12)

Appendix A estimates ordinary homogeneous SIS at modulus `q=2^24`, with 5,120 rows and either 10,240 or 15,360 columns. Its 512-level infinity-norm bounds are 4,194,306 (SUF) and 4,947,969 (EUF). Split the first 10,240 columns into square blocks `B,C`. If both blocks are invertible modulo 2, two binary linear solves produce a nonzero `w` with `[B C]w=0 mod 4`; then `X=(q/4)w` solves the full-modulus SIS equation with norm exactly 4,194,304, below both estimated bounds. For independent random blocks, the invertibility condition has constant probability, about 0.0834.

I independently verified the submitter's complete 5,120-row certificate: all residuals vanish modulo 4, the vector has 7,683 nonzero coordinates and the stated norm, and a modified-vector control fails. This invalidates the hardness estimate for those *relaxed* SIS instances. It does **not** forge a signature: the actual SUF extraction requires the response difference to have norm strictly below 4,193,956, which this certificate violates; the EUF challenge also has structural constraints erased by the estimator.

### Reproducing

The script downloads the hash-pinned [published certificate](https://github.com/amcrypto-jp/octarine-cryptanalysis/blob/v1.0.1/data/sis_witness_5120.npz) and requires NumPy:

```sh
mamba run -n sage python sign-16/reproduce_relaxed_sis.py
```

The command uses this host's NumPy-equipped Sage environment; elsewhere, any Python with NumPy installed can run the script.

## sign-16-3: A failed hash allocation leaves the previous digest in the verifier

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Octarine-128, -256 and -512 SM3 reference and optimized implementations; the SHAKE additional implementations do not allocate there
Discovery: Moderate
Exploitation: If a hash allocation fails after an earlier verification in the same process, a signature on the earlier message verifies for a new message
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-19
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/XLA3HRWS6XUK4IH2N6ZXU6YQIYOQD65W/)

Verification hashes the message representative µ and then the challenge seed (Algorithm 3, p. 26, Verify lines 5 and 9). `RRLWR_SIGN_HASH_MU` checks its own `malloc` (`hash_domain.h:200–203`) but ignores the status of the `pseudoXOF` call it makes (`:213`), and `RRLWR_SIGN_HASH_CH` does the same (`:255`). The outputs `mu_w1` and `ctildep` are uninitialised stack buffers (`sign.c:308,312`), and `pseudoXOF` returns before writing when its internal copy fails.

With the reference code at all three levels, a signature on message A was accepted for a different message B when `pseudoXOF`'s copy of the µ input (for 64- and 5,000-byte messages) or of the challenge input (947, 1,459 or 2,099 bytes) failed during the verification of B, immediately after verifying A. Without the failure, or with the stack scrubbed between the calls, B was rejected. The optimized trees behave the same.

The µ copy is sized by the message; the checked outer copy of nearly the same size is live at the same time, so only the inner one must fail. The candidate's defect is discarding the hash status and returning success.

Reclassified from High to Medium on 2026-11-23. A long attacker-chosen message can cause the failure and the result is an accepted forgery, but the failing allocation is the message copy inside the contest's provisional helper, which a replacement need not make.

### Reproducing

```sh
sh sign-16/reproduce_stale_digest.sh
```

The witness checks the unchecked calls in the six SM3 trees, then builds each reference level with `malloc` wrapped so that exactly one allocation of the targeted size fails, and requires the signature on A to verify for B only in that case.

## sign-16-4: A failed mask-seed allocation makes signing reuse the previous mask and leaks the signing key

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: Octarine-128, -256 and -512 SM3 reference and optimized implementations
Discovery: Moderate
Exploitation: If one fixed 318-byte allocation fails during signing, the call returns a valid signature made with the previous call's ρ″; s1 follows from it and the previous signature, and the rebuilt key signed a fresh message; no remote way to force the failure is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19

Signing derives the mask seed ρ″ from K, fresh randomness and µ (Algorithm 3, p. 26, Sign line 4) with `RRLWR_SIGN_HASH_RHOPP` (`sign.c:186`), which drops the `pseudoXOF` status (`hash_domain.h:237`) and returns nothing to check. When `pseudoXOF`'s 318-byte copy fails, `rhopp` keeps the previous call's value, so the masks y repeat under a different message and challenge.

With the reference code at all three levels, eight rounds of one ordinary signature followed by one faulty signature gave faulty signatures that verify. Solving z₂ − z₁ = (c₂ − c₁)·s1 from each pair, using public data only, gave the key's s1 in 6, 8 and 8 of 8 pairs. A key rebuilt from the public key and s1 signed a fresh message that the unmodified verifier accepted, and rejected for a changed message. Pairs of ordinary signatures gave no solution. The same relation holds in the optimized trees.

The failing allocation has a fixed size and is not chosen by the attacker; memory pressure or a resource limit is needed.

Reclassified from High to Medium on 2026-11-23. Anyone can exploit the faulted result from public data, but the failing allocation is a fixed-size buffer inside the contest's provisional helper, which a replacement need not have, and the attacker cannot cause the failure.

### Reproducing

```sh
sh sign-16/reproduce_stale_mask.sh
```

The witness checks the unchecked hash in the six SM3 trees and wraps `malloc` to fail that copy once per faulty call.

## sign-16-5: A failed key-derivation allocation makes key generation return the previous key pair

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Octarine-128, -256 and -512 SM3 reference and optimized implementations; the SHAKE additional implementations do not allocate there
Discovery: Moderate
Exploitation: If one fixed 108-byte allocation fails during key generation, the call returns success with the previous call's key pair, whose secret key an earlier key holder already has; no remote way to force the failure is shown
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-19

Key generation derives (ρ, ρ′, K) from the fresh seed ξ (Algorithm 3, p. 26, KeyGen line 2) with `RRLWR_SIGN_HASH_KDF` (`sign.c:65`), which drops the `pseudoXOF` status (`hash_domain.h:168`) and returns nothing to check. Its output `rho_rhoprime_K` is an uninitialised stack array (`sign.c:54`). When `pseudoXOF`'s 108-byte copy of the encoded seed fails, the array keeps the previous call's (ρ, ρ′, K), and `sig_keygen` rebuilds the same key pair from it and returns 0 (`:114`).

With the reference code at all three levels, a key generation with that allocation failing, immediately after an ordinary one, returned 0 with public and secret keys byte-identical to the previous ones. A signature made with the first secret key verified under the second public key, and was rejected for a changed message. An ordinary key generation gave a different key pair, and the same failure after the stack had been overwritten gave a key pair equal to neither. The optimized trees, built with their AVX2 flags, gave the same results.

The failing allocation has a fixed size and is not chosen by the attacker; memory pressure or a resource limit is needed.

Reclassified from High to Low on 2026-11-23. Only the holder of the previous key pair can use the result, so it does not work for an outside attacker, and the attacker cannot cause the failure.

### Reproducing

```sh
sh sign-16/reproduce_stale_keygen.sh
```

The witness checks the unchecked derivation in the six SM3 trees and wraps `malloc` to fail that copy once.

## sign-16-6: The challenge sign stream is requested with length 11 at every level instead of the specified ⌈τ/8⌉

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Octarine-128 and Octarine-256; reference, optimized and additional implementations; Octarine-512 is unaffected
Discovery: Trivial
Exploitation: A signer or verifier written from the specification derives different challenge signs and does not interoperate; no forgery
Credit: Zhengyang Wang, Yichuan Cao, Kunyu Wu, Hongbo Li and Xiao-Shan Gao, with MechCrypto assistance
Date: 2026-11-28
Reference: [Wang, Cao, Wu, Li and Gao, *MechCrypto: Agent-Assisted Cryptanalysis of the First-Round NGCC Candidates*, ePrint 2026/3050](https://eprint.iacr.org/2026/3050); [result for this candidate](https://github.com/MechMath/NGCC-results/tree/main/digital-signature/sign-16_Octarine)

Every hash and XOF input in Octarine starts with a header that contains the requested output length `o` as a four-byte field (`Head(L, o, t)`, physical p. 18), and the challenge-expansion XOF `XOF_C` uses that encoding (physical p. 19). `SampleInBall` requests the sign bits as `XOF_C(c̃, 0, 0; ⌈τ/8⌉)` (Algorithm 2 line 3, physical p. 24). With τ = 16, 36 and 87 the specified lengths are 2, 5 and 11 bytes.

The code requests 11 bytes at every level. `poly_sampleInBall` calls `RRLWR_SIGN_HASH_SAMPLE_C_DOMAIN(signs_buffer, RRLWR_SIGN_MAX_TAU_BYTES, ctilde, 0, 0)` (`sign_ring.c:93`), and `RRLWR_SIGN_MAX_TAU_BYTES` is 11, with the comment "tau = 87 is maximum number of bits" (`parameters.h:87`; `:85` in the optimized trees). The length is passed on unchanged and written into the header by `rrlwr_domain_begin` (`hash_domain.h:93,299–309`). The same lines are in all nine trees.

Because the length is part of the hashed input, the Octarine-128 and Octarine-256 sign streams are outputs for a different input than the specified one. The index stream is requested with 80 bytes in both, so the challenge positions agree and the τ signs differ. A signer that follows Algorithm 2 produces signatures that the submitted verifier rejects, and the reverse, unless all τ sign bits happen to coincide. At Octarine-512 both lengths are 11 and nothing differs.

The submitted trees agree with each other and with the KATs, so the code resolves the reading in one way. The constant is one buffer size reused for all levels, and the specification's formula is explicit, so this is a conflict and not a misprint.

### Reproducing

```sh
d=sign-16/Implementations/Reference_Implementation/Octarine-128
sed -n '93p' "$d/sign_ring.c"; sed -n '87p' "$d/parameters.h"; sed -n '93p' "$d/hash_domain.h"
```

This is a source witness.

## sign-16-7: The samplers apply the key-decoding map Dec_b to the XOF fields, which the specified D_A, D_y and D_s do not

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Octarine-128, -256 and -512; reference, optimized and additional implementations
Discovery: Trivial
Exploitation: A signer or verifier that samples `A` as Section 4 specifies derives a different matrix and does not interoperate in either direction; no forgery and no change of distribution
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-05
Original source: [GitHub issue #89](https://github.com/ngcc-dev/ngcc-harness/issues/89)

Section 4 expands `A` from `B_(i,j′) = XOF_A(ρ, i, j′; 768)` and sets `α_(i,j) = B[3j″] + B[3j″+1]·2^8 + B[3j″+2]·2^16`, a coefficient of `Z_q` with `q = 2^24` (physical p. 19). The map `Dec_b(u) = 2^(b−1) − 1 − u` is defined only for unpacking serialised keys and signatures (physical p. 21).

The code samples through its unpacking routines. `poly_uniform_public_x4` hands each XOF stream to `subpoly_unpack` (`arith/uniform.c:35–38`), whose 24-bit case stores `0x7fffff − x` (`arith/packing.c:528`); `y` and `s1` are unpacked the same way (`arith/uniform.c:68–71, 95`; `arith/packing.c:11`). The XOF inputs, lengths and bit order otherwise follow the text. As `2^23 − 1 − α ≡ α (mod 2^24)` has no solution, every coefficient of `A` differs. On streams built from the specification's `AOX1` encoding, none of the 1,024, 2,048 and 5,120 coefficients at the three levels agrees with `α`, and all agree with `Dec_24(α)`. A build whose `D_A` follows Section 4 accepts its own signatures, but it rejects every submitted signature and the submitted verifier rejects all of its signatures.

For `y` and `s1` the printed fields `ξ` and `σ` lie in `[0, 2γ1)` and `[0, 2η)`, while the text states `[−γ1, γ1 − 1]` and `[−η, η − 1]` (physical p. 20); about half of the fields fall outside, and no map is given. The code's map is `Dec_b`. Because `Dec_b` is a bijection on `b`-bit values, the code's `A`, `y` and `s1` have the specified uniform distributions, and there is no security consequence.

Fix: write the Section 4 coefficients as `Dec_b` of the fields, for example `α_(i,j) = Dec_24(…)`, as the code and KATs do.

### Reproducing

```sh
sh sign-16/reproduce_sampler_map.sh
```

The witness compares the unmodified samplers with the Section 4 formulas on XOF streams built from the specification text, then exchanges signatures between the submitted build and a build whose `D_A` follows Section 4. A build with the same replacement but the code's map is the control. About 30 seconds.

## sign-16-8: The AVX2 5-bit packer writes one byte past the Octarine-256 commitment

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Octarine-256 optimized and additional implementations; the same `packing_avx.S` is in all six AVX2 trees, but Octarine-128 and -512 never pack 5-bit values; the reference implementations are unaffected
Discovery: Trivial
Exploitation: Signing and verification store one zero byte past a stack array; the value and position are fixed; in every build tested the byte was overwritten before being read and outputs were unchanged
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-20
Original source: [GitHub issue #297](https://github.com/ngcc-dev/ngcc-harness/issues/297)

Each `.Lpack5_loop` iteration packs 16 coefficients into 10 bytes but stores 8 bytes at `r9` and 16 bytes at `r9 + 5` (`arith/packing_avx.S:813–814`). The loop runs while `r8 < 4032` (`:817`). Its last iteration, at `r9 = 620`, therefore writes bytes 620–640 of the 640-byte output, and the tail (`:819–824`) rewrites only 630–639. Octarine-256 packs w1 with 24 − 18 − 1 = 5 bits (`parameters.h:43,103`), one polynomial after another into the end of `K_rnd_mu_w1` in `sig_sign` (`sign.c:143,206`; `sign_ring.c:65`) and of `mu_w1` in `sig_verify` (`sign.c:306,374`). The last polynomial's extra byte lies past the array.

Against the scalar packer with canary bytes, the 5-bit packer wrote exactly one byte past its output in 2,003 of 2,003 runs, always 0x00, and faulted when the output ended at an inaccessible page. No other AVX2 packer or unpacker left its buffer. Under GDB, in builds with the Makefile flags, -O2, `-fstack-protector-all` and Clang 21, the next access to that byte was always a write. The optimized build's keys and signatures equal the reference ones.

Fix: Stop the loop at `r8 < 3968` and write the last two blocks with the bounded `STORE5` sequence.

### Reproducing

```sh
sh sign-16/reproduce_pack5_overrun.sh
```

The witness checks the loop and that the six `packing_avx.S` files are identical. It runs every packer against the scalar one with canaries and a guard page, then builds Octarine-256 from the three trees with the Makefile flags and compares keys and signatures. It needs AVX2 and takes about 10 seconds.
