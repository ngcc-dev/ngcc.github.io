<!-- synchronized report: kem-31/report.md -->
Candidate: QIMEN-PIKE
Family: Isogeny-based
Archive: [QIMEN-PIKE.zip](https://www.niccs.org.cn/niccs/Proposal/Public-Key%20Cryptographic%20Algorithms/Round%201%20candidates/QIMEN-PIKE.zip) (SHA-256: `eff17fd345bbb44cbaeb822bece3c0b82b8d00f49278e72a89c83e2551c1752a`)

## kem-31-1: Invalid ciphertexts trigger an assertion during decapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Submitted compressed reference implementation, NGCC-1/2/3
Discovery: Trivial
Exploitation: Unauthenticated decapsulation request aborts the process; key recovery not demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance; root-cause and memory-safety extension by Jieyu Zheng (GitHub @zhengjieyu)
Date: 2026-09-23
Follow-up source: [Jieyu Zheng's GitHub issue #22, 2026-09-26](https://github.com/ngcc-dev/ngcc-harness/issues/22)

With an honestly generated key, the all-zero ciphertext aborts decapsulation in every submitted QIMEN-PIKE parameter set. The failing assertion is `is_point_equal(PnQ, P)` in `point_ratio` (`src/ec/ref/ecx/biextension.c:185`), reached while decoding attacker-controlled ciphertext data. The existing mutation sweep also records aborts for fixed-length bit flips. All three reference KAT sets pass, so the failure is specific to malformed input rather than routine operation.

An application that decapsulates untrusted ciphertexts in-process can therefore be terminated by a single request. This is a confirmed availability failure in the submitted assertion-enabled build, not evidence of key recovery or a failure of the underlying isogeny assumption. Disabling assertions has not been established as a safe repair: malformed points must be checked and rejected explicitly before use.

Jieyu Zheng identified a concrete memory-safety root cause behind this warning. `ct_decode` decodes four attacker-controlled hint fields as signed `int` values (`pike_compressed.c:1049,1122-1128`). The reconstruction routines test only `hint < 20` before evaluating `Z_NQR_TABLE[hint]` or `NQR_TABLE[hint]` (`basis.c:1725-1727,1834-1836`), so a negative hint reads before either 20-element table. Changing any one hint of an honest ciphertext to `-1` aborted all 12 tested parameter-set/field combinations; the issue's AddressSanitizer run additionally records a 128-byte out-of-bounds read. This confirms that removing assertions is unsafe. The demonstrated consequence remains process termination: no read data is returned, and no disclosure, key recovery, or control-flow effect has been shown. Under the classification policy this remains Low and keeps its existing ID.

### Reproducing

```sh
make -C security
make -C kem-31 libs
security/ngcc_security kem-31/lib/libNGCC-1.so kem-zero
security/ngcc_security kem-31/lib/libNGCC-2.so kem-zero
security/ngcc_security kem-31/lib/libNGCC-3.so kem-zero
```

Run each separately because it aborts the process. All three reproduced locally; `make -C kem-31 test` passed all three honest-input KAT sets.

The controlled negative-hint witness preserves every other byte of an honest ciphertext and checks an honest-decapsulation control:

```sh
make -C kem-31 reproduce-hint
```

## kem-31-2: Non-canonical field encodings make ciphertexts malleable without changing the key

Severity: Critical
Status: Confirmed
Layer: Implementation
Affected: NGCC-1, NGCC-2, and NGCC-3 reference implementations
Discovery: Moderate
Exploitation: One decapsulation query on a byte-distinct copy of the challenge ciphertext
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

Additional reference: [Xiong and Wang, ePrint 2026/2232, 2026-09-28 revision, §5](https://eprint.iacr.org/archive/2026/2232/1790581014.pdf)

`fp_decode` reduces field elements modulo `p` without rejecting values at least `p`, and NGCC-1 also leaves 4 bytes of each 64-byte field slot unread. Decapsulation compares and hashes the re-encoded decoded ciphertext rather than the received bytes (`KEM_AlgorithmInstance.c:245,252`). Replacing any field element `x` by `x + p`, or changing an unread slot byte, therefore returns the honest key. The submission claims IND-CCA security, which is trivially violated.

The specification's Algorithm 15 (§3.3.2, p. 36) compares the received `ct` with the re-encryption `ct′` and uses `Hct(ct)` to derive the key. Section 3.3.1 says this hash binds the full ciphertext transcript. Appendix B.1 (p. 78) describes reduced field-element serialization, while Chapter 5 notes that NGCC-1 reserves 64 bytes for a field element that needs only 60. The specification does not define a parser for malformed byte encodings. In the submitted byte API, `ct_decode` accepts them, and `compare_ct_for_kdf` and `derive_ss_from_m_and_ct` use a fresh encoding of the decoded object (`KEM_AlgorithmInstance.c:612–633,588–605`). This normalization is where the byte-distinct alias survives the specified equality and hash steps.

### Reproducing

```sh
python3 kem-31/reproduce_ciphertext_alias.py
```

## kem-31-3: Malformed public keys hang or abort encapsulation

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NGCC-1, NGCC-2, and NGCC-3 reference implementations
Discovery: Trivial
Exploitation: A sender encapsulating to a crafted public key with square A+2 in F_{p²} loops or aborts
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-09-25

Encapsulation does not validate the public key. With the two basis hints set to zero, `ec_curve_to_basis_Tmin_from_hint` loops when `A+2` is a square in `F_{p²}` (`ec/ref/pike_ecx/basis.c:1283–1307`), a condition an attacker can choose. With the curve coefficient of NGCC-1 set to zero, encapsulation aborts on an assertion (`ec/ref/ecx/biextension.c:1448`). Honest encapsulation takes well under two seconds.

### Reproducing

```sh
python3 kem-31/reproduce_malformed_public_key.py
```

## kem-31-4: A shared torsion mask leaks a square-coset constraint on the secret degree

Severity: Medium
Status: Confirmed
Layer: Design
Affected: QIMEN-PIKE NGCC-1, NGCC-2, and NGCC-3
Discovery: Non-trivial
Exploitation: Public pairing leakage removes about two bits from the secret-degree candidate space; no oracle, key recovery, or below-target attack is established
Credit: Sun Shuzhou, with GLM-5.3 assistance
Date: 2026-10-01
Original source: [Sun's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/HKC2JLEC7CWIQHGV22RUQDIFSPI55LZT/)

Additional references: [POKÉ, ePrint 2024/624, §6.1](https://eprint.iacr.org/2024/624), and [Moriya's POKÉ weak-key analysis, ePrint 2026/1002](https://eprint.iacr.org/2026/1002)

Algorithm 9 and Equation (8.1) publish the C-torsion points `R_A=[gamma]phi(R_0)` and `S_A=[gamma]phi(S_0)` using the same scalar. On the `C1` component, Weil-pairing compatibility directly exposes

```text
e_C(R_A,S_A) = e_C(R_0,S_0)^(deg(phi) * gamma^2).
```

Because `C` is smooth, the exponent can be extracted publicly by Pohlig–Hellman. Since `gamma^2` is a square, it constrains `deg(phi)` to one quadratic-residuosity coset. The `C2` component gives the same square-coset condition after the public points are normalized onto the specified twist; it is not justified by the displayed `C1` pairing alone. This contradicts §8.3.1, which says that the critical degree information is hidden by “independent masking scalars with uniformly distributed determinants” and cannot be recovered through pairings. The compressed reference and optimized sources likewise sample one `gamma` and combine it into both basis scalars (`pike_compressed.c:163,174–175`).

The forum analysis validates the pairing invariant on all 30 KATs and demonstrates the completion algebra on reduced two-dimensional instances. Exact factor counting gives filter strengths of 1.96, 1.89, and 2.88 bits for NGCC-1/2/3; the post prints 1.88 for NGCC-3. This is a small, confirmed public leak.

The post's below-target figures come from its baseline candidate accounting, not from this filter alone. No formal eight-dimensional theta-chain recovery was run, and charging the reported approximately `2^36` field operations needed to complete each surviving candidate closes the few-bit margin. With no query oracle that amplifies the leak and no demonstrated recovery consequence, the square-coset constraint is Medium and Confirmed rather than a High recovery lead.

### Reproducing

```sh
python3 kem-31/reproduce_pairing_constraint.py
```

The local witness checks Algorithm 9, the contradictory §8.3.1 sentence, and the shared-mask data flow in both submitted source trees. It then exhaustively demonstrates on a small composite modulus that a common mask confines the public exponent to one square coset, whereas independent masks cover the full unit group. It does not reproduce the 30-vector pairing calculation or a formal-parameter key recovery.

## kem-31-5: The Lucas ladder branches on every bit of a secret exponent

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: NGCC-1, -2 and -3; reference and optimized implementations
Discovery: Trivial
Exploitation: Local branch trace of the encryption exponent, from which the message mask follows, and of the long-term decryption exponent; not measured, no recovery demonstrated
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-15
`lucas_sequence` evaluates a Lucas ladder with `if (bit == 1) { … } else { … }` for each exponent bit (`src/gf/ref/gfx/fp2.c:332–357`). Both arms cost one multiplication and one squaring, so total time is flat, but the branch taken and the operands touched follow the bit.

Encryption calls it with the exponent `t1·t2 mod D` on a public pairing value and masks the message with a hash of the result (`pike_compressed.c:796`). That exponent is the per-ciphertext secret: a branch trace of one encapsulation, or of the re-encryption inside decapsulation, gives it, and the mask, the message and the shared secret follow. Decryption calls the same function with an exponent derived from the long-term secret isogeny data (`:1005`). The specification states that the field layer "runs in constant time on all secret-dependent inputs" (p. 81).

The code was not instrumented or timed for this entry.

Constant-time fix (easy, hence Low): compute both updates and select with the conditional swap the field layer already provides.

### Reproducing

```sh
sed -n '332,357p' kem-31/Implementations/Implementations/src/gf/ref/gfx/fp2.c
grep -rn 'lucas_sequence(' kem-31/Implementations/Implementations/src/pike/ref/pikex_compressed/pike_compressed.c
```

This is a source witness.

## kem-31-6: Optimized key generation writes one element past the isogeny degree array

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Optimized implementation, NGCC-1, NGCC-2 and NGCC-3; the reference implementation is not affected
Discovery: Trivial
Exploitation: None shown; a fixed two-byte zero write into structure padding in every key generation, independent of any input, with keys, ciphertexts and shared secrets unchanged
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/A4FNTSCHPPZZFJGKEZT3DDCKX4SAABTO/)

In the optimized tree, `TORSION_ODD_PRIMEPOWERS` has four entries at every level, the last equal to 1 (`src/precomp/ref/NGCC_{1,2,3}/torsion_constants.c:18,39,60`). `ec_degree_odd_t` is `uint16_t[P_LEN + M_LEN]`, three elements (`src/ec/ref/include/ec.h:105`). `id2iso_ideal_to_kernel_dlogs_odd` zeroes one degree per table entry (`src/id2iso/ref/id2isox/id2iso.c:158–161`), so every key generation executes `(*deg)[3] = 0`. The reference tree's table has three entries. The optimized tree's generator lacks the `[:-1]` that trims the list in the reference tree (`scripts/precompute_torsion_constants.sage:58`).

The array is the last member of `ec_isog_odd_t`, and the only caller passes the `degree` member of key generation's stack object (`id2iso.c:262`, `pike_compressed.c:93,193`). The two bytes therefore fall in the structure's tail padding (bytes 1038–1039 of 1040 at NGCC-1), which nothing reads. The fourth iteration has no other effect because the gcd with 1 is 1. Built with the tree's Release flags under GCC 15.2, the optimized tree reproduces the official KATs at all three levels. `-fsanitize=bounds` reports the write; AddressSanitizer does not.

The tree's own check at `id2iso.c:268` asserts that the two sizes are equal. The optimized tree therefore aborts in every key generation unless assertions are compiled out, as its documented Release build does.

### Reproducing

```sh
sh kem-31/reproduce_torsion_oob.sh
```

The witness checks the dimensions in both trees, then builds each level of each tree in a temporary directory with `-fsanitize=bounds`; the reference tree is the control. It needs x86-64 with BMI2 and ADX, GCC and GMP, and takes about 15 seconds.

## kem-31-7: Every key generation and decapsulation leaks a theta-chain array

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: NGCC-1, NGCC-2 and NGCC-3; reference and optimized implementations
Discovery: Trivial
Exploitation: Unbounded memory growth in a long-running process; each decapsulation query, accepted or implicitly rejected, adds 0.7–7.7 MB; no disclosure or corruption
Credit: LK-PQC-Hunter (NGCC PKC Forum sender), using the LKQ PQC Hunter automated tool, noted the leak; sites and measurement by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-11-23
Original source: [LK-PQC-Hunter's PKC Forum post](https://list.niccs.org.cn/archives/list/pkcforum@list.niccs.org.cn/message/A4FNTSCHPPZZFJGKEZT3DDCKX4SAABTO/)

`theta_chain_comput_strategy` allocates the steps of each dimension-two isogeny chain with `out->steps = malloc((n - 1) * sizeof(theta_isogeny_t))` (`src/hd/ref/hdx/theta_isogenies.c:1472`; optimized tree `:1486`), and neither tree frees it. Key generation computes two chains (`pike_compressed.c:215,253`), decryption one (`:968`) and encryption none. The array has a fixed size: 736,488 bytes at NGCC-1, 1,930,584 at NGCC-2 and 7,665,000 at NGCC-3.

With `malloc` and `free` wrapped, each `kem_keygen` left two more arrays live, each `kem_dec` one and each `kem_enc` none, at every level. Over 20 calls of each at NGCC-1 the growth was exactly linear. Decapsulation decrypts before its re-encryption check, so an implicitly rejected ciphertext leaks the same array. Key generation also leaks one GMP integer of about 100–330 bytes (`tmp` in `endomorphism_application_even_basis`, `id2iso.c:67`).

Fix: free `hd_isog.steps` before the second chain and at the end of `keygen` and `decrypt`.

### Reproducing

```sh
sh kem-31/reproduce_keygen_leak.sh
```

The witness builds each level of the reference tree with the uniform build's flags and no sanitizer, wraps `malloc` and `free` at link time, and counts live blocks after two calls of each operation and one decapsulation of a ciphertext with a flipped byte. A build with the fix leaves nothing live. It also runs the optimized tree at NGCC-1 and takes about 30 seconds.

## kem-31-8: Key generation draws q from a quarter of the specified range

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: QIMEN-PIKE NGCC-1, NGCC-2 and NGCC-3; compressed reference and optimized key generation and the uncompressed reference variant
Discovery: Moderate
Exploitation: The submitted code has half as many distinct secret degrees as the specification; no security consequence identified
Credit: Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-02

Algorithm 7 (physical p. 35) and Algorithm 16 (p. 42) draw `q` uniformly from `{0, …, 2^(a−2) − 1}`, repeat until `gcd(q(2^(a−2) − q), 2·C·D) = 1`, and use `q(2^(a−2) − q)` as the degree of the secret isogeny. The code sets `A = 2^a/4` as specified, but draws `q` from `[0, 2^a/16]` (`pike_compressed.c:122–123,145` in the reference and optimized trees; `pike.c:103–104,109` in the uncompressed variant). The comment above the loop in `pike_compressed.c` still says `[0, TORSION_PLUS_2POWER)`. With `a` = 162, 260 and 514, key generation therefore uses only odd `q` below 2^158, 2^256 and 2^510.

Because `q` and `2^(a−2) − q` give the same degree, the specified range produces each valid degree twice. The code's range produces each degree once but covers a quarter of the values, so it has about half as many distinct secret degrees, one bit fewer. The submitted key distribution therefore differs from the specified one. No attack is known to benefit from the narrower range.

### Reproducing

```sh
make -C kem-31
python3 kem-31/reproduce_degree_range.py
```

The script checks both algorithms and the three code paths, then generates 32, 24 and 16 keys at NGCC-1, -2 and -3 with the submitted library and reads `q` from each secret key. Every `q` is odd and below 2^(a−4). Under the specified range, all of them would fall there with probability about 2^-64, 2^-48 and 2^-32 respectively.

## kem-31-9: Unsynchronized global kernel-point array `K[83]` crashes or breaks concurrent KEM calls

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: Reference (Implementations/Implementations) and Optimized (Implementations/Optimized_Implementation) QIMEN-PIKE across all three parameter sets (NGCC-1, NGCC-2, NGCC-3) during concurrent kem_keygen, kem_enc, or kem_dec calls; single-threaded calls are not affected
Discovery: Trivial
Exploitation: Under mutex-serialised get_random_number without sanitizers, concurrent NGCC-1 calls abort with SIGABRT in 100% of default builds (20/20 Reference -O2 and 10/10 Reference/Optimized -O3 kem_dec, 8/8 kem_enc, 6/6 kem_keygen) and fail with rc=-1 or unusable keys under -DNDEBUG (0/200 Reference and 0/100 Optimized valid kem_dec ok, 0/16 kem_enc decapsulating, 5/6 kem_keygen all-zero pk); zero invalid ciphertexts were accepted and zero cross-thread secret leaks were observed in the tested runs
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; Optimized/-DNDEBUG/kem_enc/kem_keygen verification and _Thread_local control by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-22
Original source: [GitHub issue #366](https://github.com/ngcc-dev/ngcc-harness/issues/366)

`src/ec/ref/ecx/kps.c:6` declares the file-scope global `ec_point_t K[83];` (`src/ec/ref/include/isog.h:18`: `extern ec_point_t K[83];`), byte-identical in `Implementations/Implementations` (Reference) and `Implementations/Optimized_Implementation` and linked into all three parameter sets (`NGCC-1`, `NGCC-2`, `NGCC-3`). `kps_t` (`kps.c:52–66`) populates `K`, while `xisog_t` (`xisog.c:11–55`) and `xeval_t` (`xeval.c:29–50`) read `K` back during odd-degree isogeny evaluation. All three public APIs reach this path through `ec_eval_odd` (`isog_chains.c:90,105`): `kem_keygen` via `keygen` (`pike_compressed.c:197`), `kem_enc` via `encrypt` (`:612,761`), and `kem_dec` via Fujisaki–Okamoto re-encryption in `encrypt` (`:612,761`, which does not touch `drng_algorithm`). Both trees also have additional unsynchronized state in `static spint R = 0;` inside `modcmv` and `modcsw` (`modarith_p479.c:502,519`, `modarith_p765.c:635,652`, `modarith_p1534.c:1004,1021`), a blinding word that cancels arithmetically in single-threaded execution.

In unsanitized `NGCC-1` audit runs with `get_random_number` mutex-serialised, single-threaded controls (Reference `-O2`, Optimized `-O3 -mbmi2 -madx`, and Reference `-O3 -DNDEBUG`) passed `10/10` valid decapsulations with `0` invalid accepts. In default assertion-enabled builds, concurrent calls aborted with `SIGABRT` in `20/20` Reference `-O2`, `10/10` Reference `-O3`, and `10/10` Optimized `-O3` `kem_dec` runs (`biextension.c:1448`, `test_point_order_twof`), `8/8` `kem_enc` runs (`biextension.c:1448`), and `6/6` `kem_keygen` runs (`theta_isogenies.c:1642`/`1487`). Under `-DNDEBUG`, `0/200` Reference and `0/100` Optimized valid concurrent `kem_dec` calls succeeded (`rc = -1`), with `0` wrong shared secrets, `0` cross-thread leaks, and `0/150` invalid ciphertexts accepted; `0/16` concurrent `kem_enc` ciphertexts decapsulated; and `5/6` concurrent `kem_keygen` pairs emitted unusable all-zero public keys. With `K[83]` and `R` declared `_Thread_local`, `40/40` concurrent `kem_dec` calls succeeded (`0/20` invalid accepts), `8/8` `kem_enc` ciphertexts decapsulated, `8/8` `kem_keygen` keys passed self-check, `0` crashes occurred, and ThreadSanitizer reported `0` warnings (versus 1,675 warnings naming `K` and `R` in the unpatched build).

No invalid ciphertext acceptance or cross-thread secret leak was observed in the tested runs; the ICCS API does not promise thread safety and single-threaded calls are unaffected, so the severity is Low (parallel to `kex-08-7` and `sign-26-12`).

Fix: Allocate `K` on the stack inside `ec_eval_odd` and pass it explicitly to `kps_t`, `xisog_t`, and `xeval_t` (or declare `K` and `R` as `_Thread_local`).

### Reproducing

```sh
sh kem-31/reproduce_kps_global_race.sh
```

The default witness verifies `kps.c:6`, `isog.h:18`, the `ec_eval_odd` call sites, and `modarith_p{479,765,1534}.c` in both Reference and Optimized trees, then builds `NGCC-1` Reference at `-O2` (default assert build, `-DNDEBUG` build, and a `_Thread_local K[83]` + `_Thread_local R` control with assertions enabled) without sanitizers and with `get_random_number` mutex-serialised. It checks single-threaded controls (`4/4` valid ok, `2/2` invalid rejected), confirms `5/5` concurrent `kem_dec` subprocesses abort with `SIGABRT` (`test_point_order_twof`) in the default build, confirms concurrent `kem_dec` (2 valid + 1 invalid threads: 30 valid and 15 invalid calls) fails valid decapsulations with `0` wrong shared secrets, `0` invalid accepts, and `0` cross-thread leaks under `-DNDEBUG`, and confirms the `_Thread_local` control passes `30/30` valid and rejects `15/15` invalid calls with `0` crashes. It needs `gcc` and GMP and takes about 12–16 seconds.

## kem-31-10: Unverified subexponential quantum EndRing proposal targets QIMEN-PIKE's prime sizing across NGCC-1, NGCC-2 and NGCC-3

Severity: Low
Status: Lead
Layer: Design
Affected: QIMEN-PIKE NGCC-1 (`log2 p = 478.47`), NGCC-2 (`764.81`) and NGCC-3 (`1533.10`)
Discovery: Moderate
Exploitation: Unverified preprint lead; no concrete non-moduli quantum circuit cost for QIMEN-PIKE's primes has been computed and no key recovery has been run
Credit: Anthropic (underlying unverified preprint `hexagon:2612.05516v1`); QIMEN-PIKE parameter-set mapping by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2026-12-23

Reference: [Anthropic, *A subexponential quantum algorithm for the supersingular endomorphism ring problem*, `hexagon:2612.05516v1` (December 2026)](https://hexagonmath.org/2612.05516v1); see [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html) for the shared evaluation of the preprint's unverified status, Rankin–Selberg GRH / external dependencies, non-rigorous Estimate B caveats, and idealized G-cost model.

Section 8.1 (physical p. 60) and Table 8.2 (p. 69) of `kem-31-spec.pdf` treat the supersingular endomorphism ring problem (`Problem 8.1.1`) as an upper bound on QIMEN-PIKE's security and price quantum `EndRing` at `O~(p^(1/4))`, giving `2^120`, `2^191` and `2^383` against NGCC-1/2/3's claimed quantum targets of `80`, `128` and `256` bits.

- **Relation between `End(E_A)` and secret-key recovery (qualified):** Paralleling the POKÉ remark in `hexagon:2612.05516v1` §1.5 (p. 6), QIMEN-PIKE publishes `(R_A, S_A) = [γ]φ(R_0, S_0)` on `E_0[C]` under one scalar `γ` (`C = C_1 C_2 ≈ 2^327.3, 2^512.7, 2^1025.2`, against `deg φ = q(2^(a−2) − q) ≤ 2^318, 2^514, 2^1022`). The preprint's sufficient torsion condition for `±φ` to be the unique least-degree isogeny matching that projective action (`C > 2·deg φ`) holds for **NGCC-1** (`2^327.3 > 2^319`) and **NGCC-3** (`2^1025.2 > 2^1023`), but is **not guaranteed for all NGCC-2 keys** (`C ≈ 2^512.7 < 2^515`, and still below `2^514.6` under `kem-31-8`). Although the index-`C^3` sublattice of `Hom(E_0, E_A)` matching the projective `C`-torsion action has a large Minkowski length scale (`sqrt(p)·C^(3/2) ≈ 2^730, 2^1151, 2^2304`), a large lattice determinant gives only a heuristic expectation rather than a proof that `±φ` is uniquely shortest. Accordingly, recovering QIMEN-PIKE's original secret key `(q, α_2, β_2, δ_D)` from `End(E_A)` (via lattice reduction for `±φ` and `q`, smooth `2^a`-torsion discrete logarithms for `α_2, β_2`, and Shor's algorithm on `E_A[D]` in `O((log D)^3)` gates for `δ_D`) is not unconditionally proved for NGCC-2 without a separate uniqueness argument; this Lead rests primarily on §8.1's stated `EndRing` hardness premise.
- **Parameter-set impact:** Under Rankin–Selberg GRH, Theorem A/E (`L_p[1/2, sqrt(3/8)]`) applies asymptotically to all three QIMEN-PIKE primes, superseding Table 8.2's `p^(1/4)` scaling. Because QIMEN-PIKE uses primes of the form `p = 2^a C_1 D D' − 1` (`2^a ≈ p^(1/3)`) rather than `c_0·2^f − 1`, Estimate B's level-2 theta circuit does not apply verbatim without adaptation to non-power-of-two moduli or smooth levels. As bit-length context only, Estimate B's unbounded-depth G-cost counts on `c_0·2^f − 1` primes give `2^(83±5)` at 505 bits (near NGCC-1's `478.47`-bit prime and `λ_q = 80` target), `2^(91±5)` at 669 bits and `2^106` at 1024 bits (bracketing NGCC-2's `764.81`-bit prime well below its `λ_q = 128` target), and `2^124` at 1536 bits (vs NGCC-3's `1533.10`-bit prime and `λ_q = 256` target). Classical `p^(1/3)` scaling (`2^159.5`, `2^254.9`, `2^511.0`) remains near or above the 128/256/512-bit classical targets.

### Reproducing

Compare §8.1 and Table 8.2 of `kem-31-spec.pdf` against `hexagon:2612.05516v1` and [SQIsign-23](https://ngcc.dev/nist/reports/SQIsign-23.html), and verify QIMEN-PIKE's exact prime bit-lengths, `C` versus `2·deg φ` bounds, and sublattice scales from the Chapter 5 / Table 8.1 parameters.

## kem-31-11: Key generation runs variable-time GMP and secret-dependent branches on ideal.norm and ideal.lattice

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: Reference (Implementations/Implementations) and Optimized (Implementations/Optimized_Implementation) QIMEN-PIKE across all three parameter sets (NGCC-1, NGCC-2, NGCC-3)
Discovery: Moderate
Exploitation: Local branch, call-count, and variable-time GMP execution trace of secret key-generation ideal data during one-shot key generation; no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance.
Date: 2026-12-26
Original source: [GitHub issue #439](https://github.com/ngcc-dev/ngcc-harness/issues/439)

In all six submitted compressed QIMEN-PIKE trees (Reference and Optimized × NGCC-1/2/3), live `kem_keygen` (`src/pike/ref/pikex_compressed/pike_compressed.c:115,158–160,178,191–193`) initializes `scalar` to `0` at `:115` and omits `ibz_mul(&scalar, &TORSION_ODD_MINUS, &TORSION_ODD_PLUS)` before calling `quat_lideal_create_from_primitive(&ideal, &tau, &scalar, &MAXORD_O0, &QUATALG_PINFTY)` at `:192` (unlike the unbuilt uncompressed variant `src/pike/ref/pikex/pike.c:156`, which sets `scalar = C_1·C_2`; `pike_compressed.c` only assigns `scalar` later at `:208`). Because `quat_lideal_create_from_primitive` (`src/quaternion/ref/generic/ideal.c:53`) computes `ibz_gcd(&lideal->norm, &lideal->norm, N)`, `ideal.norm` becomes the full secret-dependent integer `q·(A − q)·C_1·C_2` rather than the public constant `C_1·C_2`.

`pike_compressed.c:193` then passes `ideal` into `id2iso_ideal_to_isogeny_odd` (`src/id2iso/ref/id2isox/id2iso.c:251–295`), which calls `id2iso_ideal_to_kernel_dlogs_odd` (`:111–236`) and `ibz_to_digit_array` (`:281–294` -> `ibz_to_digits`, `src/intbig/ref/generic/intbig.c:740–766`, branching on `mpz_size` at `:744,749`). Inside `id2iso_ideal_to_kernel_dlogs_odd`, `quat_lideal_generator` (`:127`) invokes `quat_lideal_generator_coprime` (`ideal.c:180–245`), a variable-trip 4D lattice search with early exit `goto fin;` (`:231–232`) and variable-time GMP divisions/GCDs; `:158–183` calls variable-time GMP `ibz_gcd(&tmp, norm, &TORSION_ODD_PRIMEPOWERS[i])` (`:160`), `if (!ibz_is_one(&tmp))` (`:162`), `ibz_div` (`:177`), and `while (!ibz_is_one(&tmp))` (`:179`); `:189–200` performs GMP `ibz_mod`/`ibz_gcd` and a secret-dependent column switch `if (ibz_cmp(&tmp, &ibz_const_one))` (`:195`) from `mat[*][0]` to `mat[*][1]` (`:197–198`); and `:219–229` runs GMP `ibz_crt` (`mpz_gcdext`/`mpz_invert`). Disassembly confirms that all variable-time GMP calls and conditional branches remain across GCC and Clang `-O2`, `-O3`, and `-Os` builds.

Across 15 live honest NGCC-1 keys (Reference `-O2`, with live reachability also confirmed in Optimized `-O3 -mbmi2 -madx`), `ideal.norm` varied between `10` limbs (`639` bits, `1/15` keys) and `11` limbs (`643–645` bits, `14/15` keys), `quat_lideal_generator_coprime` executed `14–60` GCD calls (`14, 18, 41, 49, 60` across the 15 keys), and the `id2iso.c:195` column switch fired `0/3` times in `9/15` keys and `1/3` time in `6/15` keys. As a control on honest keys, `isog.degree` stayed constant at `(5, 46, 55)` in `15/15` keys (so taint hits at `id2iso.c:162,179` arise from taint propagating through `ibz_gcd`, while `ibz_gcd` at `:160` itself runs variable-time GMP on the secret `ideal.norm`).

Standalone Valgrind Memcheck taint runs (`--error-limit=no`, NGCC-1, GCC `-O2` and Clang `-O2`) confirm `0` errors from `0` contexts on the untainted control, `7,046` errors (`984` contexts, GCC `-O2`) when tainting only `ideal.norm` limbs (`scalar = 0`), and `8,825` errors (`1,151` contexts, GCC `-O2`) / `8,837` errors (`1,306` contexts, Clang `-O2`) when setting `scalar = C_1·C_2` as in `pike.c:156` (making `ideal.norm` the public 6-limb constant) and tainting only `ideal.lattice.basis`. Restoring `scalar = C_1·C_2` alone therefore does not eliminate the side-channel leakage.

Appendix B of `kem-31-spec.pdf` (physical p. 81) claims constant-time execution only for the finite-field layer, not the quaternion/GMP key-generation routines. Although key generation is one-shot (unlike per-signature leakage in `sign-26-8` and `sign-27-10`) and no physical timing channel or key recovery has been demonstrated, replacing the variable-trip 4D lattice generator search and GMP GCD/CRT/column-switch pipeline with fixed-width constant-time arithmetic requires a moderate algorithmic rewrite, setting the rating at Medium (parallel to `sign-26-8` and `sign-27-10`; other variable-time keygen GMP calls such as `represent_integer` at `pike_compressed.c:178` and `ibz_gcd` at `:152` remain outside this entry's scope).

Fix: Compute `scalar = TORSION_ODD_MINUS * TORSION_ODD_PLUS` before `quat_lideal_create_from_primitive` (matching `pike.c:156`) so `ideal.norm` is public, and replace `quat_lideal_generator_coprime`, `id2iso_ideal_to_kernel_dlogs_odd`, and `ibz_to_digits` with fixed-width constant-time arithmetic and branchless column selection.

### Reproducing

```sh
sh kem-31/reproduce_keygen_gmp_leak.sh
```

The witness verifies the cited lines in both Reference and Optimized trees (and `pike.c:156`), runs 15 live honest NGCC-1 Reference (plus 2 Optimized when BMI2/ADX are available) `kem_keygen` calls via link-time `--wrap` to observe variable `ideal.norm` limb/bit counts, variable `quat_lideal_generator_coprime` GCD counts, variable `id2iso.c:195` column switches, and constant honest `isog.degree = (5, 46, 55)`, checks `objdump` disassembly under GCC and Clang, and runs standalone Valgrind Memcheck taint tests (untainted control, `ideal.norm` taint, and `ideal.lattice` taint with `scalar = C_1·C_2` restored).

## kem-31-12: Decapsulation ibz_sqrt_mod_2e branches on every lifted secret bit with per-bit GMP heap allocations

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference (Implementations/Implementations) and Optimized (Implementations/Optimized_Implementation) QIMEN-PIKE across all three parameter sets (NGCC-1, NGCC-2, NGCC-3)
Discovery: Moderate
Exploitation: Local branch, execution, or allocator trace of per-bit GMP heap allocations inside decapsulation prior to Fujisaki–Okamoto re-encryption validation; no wall-clock timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance.
Date: 2026-12-26
Original source: [GitHub issue #434](https://github.com/ngcc-dev/ngcc-harness/issues/434)

Across all six submitted QIMEN-PIKE implementations (Reference and Optimized × NGCC-1/2/3), live `kem_dec` (`src/ngcc/common/KEM_AlgorithmInstance.c:227` -> `decrypt` in `src/pike/ref/pikex_compressed/pike_compressed.c:949–961`, executed before the Fujisaki–Okamoto re-encryption check at `KEM_AlgorithmInstance.c:245`) calls `ibz_sqrt_mod_2e(&res, &ressqr, TORSION_PLUS_EVEN_POWER)` at `pike_compressed.c:950`, and conditionally a second time at `:959` when `res^2 != ressqr (mod 2^e)` (`if (test != 0)` at `:956`). The exponent `TORSION_PLUS_EVEN_POWER` is `162`, `260`, and `514` at NGCC-1, NGCC-2, and NGCC-3 (`159`, `257`, and `511` lifting iterations).

`ibz_sqrt_mod_2e` (`src/intbig/ref/generic/intbig.c:1242–1282`, byte-identical in Reference and Optimized) lifts `sqrt(a) mod 2^e` bit-by-bit in `for (int i = 4; i <= e; i++)` (`:1254`). For each lifted bit `j = i - 2` (`j = 2..e-2`), `if (!ibz_is_zero(&x_squared))` (`:1263–1270`) conditionally invokes `ibz_init(&quarter_N)` (`__gmpz_init`), `ibz_div_2exp(&quarter_N, &N, 2)` (`__gmpz_tdiv_q_2exp`, performing a dynamic GMP heap `malloc`), `ibz_add`, and `ibz_finalize(&quarter_N)` (`__gmpz_clear`, heap `free`) whenever bit `j` of the lifted root `r ≡ 1 (mod 4)` is `1`. As a secondary implementation bug, `:1281` returns `0` unconditionally, contradicting its `@returns 1 if square root exists and was computed, 0 otherwise` comment at `:1237`.

In `pike_compressed.c:917–950`, `ressqr = dlog_{r1}(r2)` depends directly on the long-term secret scalars `(q, α, β)` applied to the ciphertext points (mixing long-term and ciphertext scalars on honest ciphertexts, and evaluating directly to `(q^2 α β)^(-1) mod 2^a` on a chosen ciphertext with `E_B = E_{AB}` and `(Ppls_B, Qpls_B) = (Ppls_{AB}, Qpls_{AB})`, reached before FO validation). Disassembly across seven GCC and Clang `-O2`/`-O3`/`-Os` builds confirms that the conditional branch at `intbig.c:1263` and conditional `__gmpz_init`/`__gmpz_clear` calls are preserved in every build.

Standalone calls to `ibz_sqrt_mod_2e` instrumented with `mp_set_memory_functions` across `e ∈ {162, 260, 514}` confirm one dynamic GMP heap `malloc` and `free` per lifted `1`-bit (`4` allocations for `s = 0x1` at `e = 162` up to `505` allocations for `s = 0x5a3c9e17` at `e = 514`, with every call returning `0`). Standalone Valgrind Memcheck runs at `e = 162` tainting only `ressqr` limbs report `629` errors across all four GCC/Clang `-O2`/`-O3` builds, citing `intbig.c:1263`, against `0` errors on the untainted control. In end-to-end NGCC-1 `kem_dec`, 15 honest trials (Reference `-O2`) split into `6/15` one-call executions (`73..97` `__gmpz_init`, `75..99` GMP heap allocations) and `9/15` two-call executions via `pike_compressed.c:956` (`236..246` `__gmpz_init`, `239..249` allocations). Holding a single public ciphertext `ct` fixed and varying only the secret key, honest `sk1` (`rc = 0`) ran `1` call / `73` inits / `75` allocs, a 1-bit-modified `sk2` (`sk[25] ^= 0x04`, `rc = -1`) ran `2` calls / `260` inits / `263` allocs (matching `1 / 73` vs `2 / 260` in Optimized `-O3 -mbmi2 -madx`), and an independent honest `sk3` (`rc = -1`) ran `2` calls / `252` inits / `255` allocs.

Appendix B of `kem-31-spec.pdf` (p. 81) makes its constant-time claim only for the finite-field layer, not the GMP `intbig` layer. Because no wall-clock/cache timing channel or key/message recovery has been demonstrated end-to-end (within `~98M`-cycle NGCC-1 decapsulation) and the repair is local (a fixed-width branchless Hensel lift plus constant-time sign selection), this is rated Low (consistent with `kem-31-5`).

Fix: Replace `ibz_sqrt_mod_2e` with an allocation-free, fixed-width, branchless Hensel lift over `uint64_t[ceil(e/64)]` (and return the documented success status), and replace the `if (test != 0)` fallback at `pike_compressed.c:955–961` with constant-time selection.

### Reproducing

```sh
sh kem-31/reproduce_dec_sqrt_mod_2e_leak.sh
```

The witness audits `intbig.c:1237,1242–1282`, `pike_compressed.c:950,959`, `KEM_AlgorithmInstance.c:227,245`, and `TORSION_PLUS_EVEN_POWER` across both Reference and Optimized trees, measures standalone `ibz_sqrt_mod_2e` `__gmpz_init` and GMP heap allocation counts across `e ∈ {162, 260, 514}` (and verifies `ret = 0`), checks GCC/Clang disassembly and Valgrind Memcheck taint errors (`629` vs `0` control at `e = 162`), and runs end-to-end NGCC-1 Reference and Optimized `kem_dec` on a fixed public ciphertext across distinct secret keys.

## kem-31-13: Decapsulation branches on secret values in fp2_dlog_2e_rec, theta_isogenies, ec, ibz_to_digits, and Optimized fp_inv

Severity: Low
Status: Confirmed
Layer: Side-channel
Affected: Reference (`Implementations/Implementations`) and Optimized (`Implementations/Optimized_Implementation`) QIMEN-PIKE across all three parameter sets (`NGCC-1`, `NGCC-2`, `NGCC-3`) for the shared non-GMP decapsulation sites; Optimized `NGCC-1`, `NGCC-2`, and `NGCC-3` for the `fp_inv` zero-check early return; Optimized `NGCC-1` under Clang `-O3` for `fp_sqrt`
Discovery: Moderate
Exploitation: Local branch, instruction-count, or microarchitectural trace of secret-dependent control flow inside decapsulation prior to Fujisaki–Okamoto re-encryption validation, including per-bit `fp2_mul` count asymmetry in `fp2_dlog_2e_rec` and an Optimized `fp_inv` zero-check early return contradicting Appendix B; no wall-clock timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University, with AI assistance
Date: 2026-12-28
Original source: [GitHub issue #500](https://github.com/ngcc-dev/ngcc-harness/issues/500)

Distinct from `kem-31-5` (`lucas_sequence`), `kem-31-11` (keygen GMP), and `kem-31-12` (`ibz_sqrt_mod_2e`), this finding covers the non-GMP secret-dependent branches executed during decapsulation (`KEM_AlgorithmInstance.c:227` -> `decrypt()`, reached unconditionally before the Fujisaki–Okamoto re-encryption check at `:245`). Expanding the scope beyond issue #500 (which attributed the sites only to the Optimized tree and omitted `NGCC_2`), `src/ec/ref/ecx/biextension.c`, `src/ec/ref/pike_ecx/ec.c`, `src/intbig/ref/generic/intbig.c`, `src/pike/ref/pikex_compressed/pike_compressed.c`, and `src/ngcc/common/KEM_AlgorithmInstance.c` are byte-identical between Reference (`Implementations/Implementations`) and Optimized (`Implementations/Optimized_Implementation`), and `src/hd/ref/hdx/theta_isogenies.c` differs only by `PIKE_PROFILE_*` instrumentation macros. Accordingly, all non-`fp_inv` decapsulation branches affect **both Reference and Optimized across all three parameter sets (`NGCC-1`, `NGCC-2`, `NGCC-3`)**:
- **`biextension.c`:** `fp2_dlog_2e_rec` (`:456,466`) branches on every recovered bit of the secret discrete logarithm `ressqr` and performs `stacklen - 1` additional `fp2_mul` calls (`:474`) on each `1`-bit (an operation-count asymmetry in addition to the branch trace); `translate` (`:203,207`) branches on `fp2_is_zero(&T->z)` and `fp2_is_zero(&T->x)`.
- **`theta_isogenies.c`:** secret-dependent zero checks in `base_change` (Reference `:100` / Optimized `:101`), `gluing_comput` (`:387–395` / `:390–398`), `gluing_eval_point` (`:488` / `:492`), and `splitting_comput` (`:1147` / `:1158`).
- **`ec.c`:** `is_jac_equal` (`:649`), `DBL` (`:692`), and `ADD` (`:743,748`).
- **`intbig.c`:** `ibz_to_digits` (`:744,749`), branching and looping on the secret GMP limb count `mpz_size(*ibz)`.

In the finite-field layer, the Optimized implementation introduces two additional secret-dependent branches:
- **Optimized `fp_inv` across all three parameter sets (including `NGCC_2`, omitted by #500):** `NGCC_1/fp_p479.c:342`, `NGCC_2/fp_p765.c:345`, and `NGCC_3/fp_p1534_opt.c:367` all execute `if (is_zero_montgomery(*a)) { fp_set_zero(a); return; }` before inverting, whereas Reference `fp_inv` (`fp_p479.c:66`, `fp_p765.c:66`, `fp_p1534.c:66`) calls branchless `modinv` unconditionally. Disassembly confirms conditional jumps in Optimized `fp_inv` at all three levels under both GCC `-O3` and Clang `21.1.8` `-O3`. This directly contradicts `kem-31-spec.pdf` Appendix B (physical p. 81), which states that the finite-field layer runs in constant time on all secret-dependent inputs.
- **Optimized `NGCC_1` `fp_sqrt` under Clang `-O3`:** Clang `21.1.8` `-O3` compiles the masked sign selection in `NGCC_1/fp_p479.c:363` (`sign_montgomery(root)`) into a conditional jump (`test $0x1, %al; je`), whereas GCC `-O3` keeps `fp_sqrt` branchless (`0` jumps without stack protector).

In separate full-matrix Valgrind Memcheck (ctgrind) audit runs on `NGCC-1` `decrypt()` tainting only `sk.{deg, alpha, beta, iota}` (with untainted controls reporting `0` errors / `0` contexts and identical recovered plaintext `ok = 1` across all builds), every cited site is confirmed on the audit seed: Optimized GCC `-O2 -mbmi2 -madx` reports `3,227` errors / `387` contexts (`18` non-GMP candidate sites + `2` wrappers + `28` GMP), Optimized shipped CMake GCC `-O3 -funroll-loops -mbmi2 -madx` reports `10,256` errors / `621` contexts (`23` non-GMP sites including inlined `ibz_sqrt_mod_2e:1263` + `3` wrappers + `31` GMP), Optimized Clang `21.1.8` `-O3 -mbmi2 -madx` reports `3,243` errors / `401` contexts (`20` non-GMP sites including `fp_sqrt`/`sign_montgomery` + `2` wrappers + `28` GMP), and Reference GCC `-O2` reports `3,213` errors / `385` contexts (`17` non-GMP sites — every non-GMP site except Optimized-only `fp_inv` — + `2` wrappers + `28` GMP). By contrast, the registered standalone witness script (`kem-31/reproduce_dec_nongmp_branches.sh`) runs Valgrind Memcheck only on `NGCC-1` built with the selected `$CC` (default `gcc`) at `-O2`: on its witness seed, Reference `-O2` reports `3,257/386` (without `fp_inv`) and Optimized `-O2 -mbmi2 -madx` (when BMI2/ADX are present) reports `3,271/388` (`+14` errors / `+2` contexts from `fp_inv`) against `0/0` untainted controls, while checking Optimized `fp_inv` (`NGCC-1/2/3`) and `NGCC-1` `fp_sqrt` via `-O3` disassembly under `$CC` and optional Clang.

Note that the full `decrypt()` Valgrind trace also exercises `28–31` variable-time GMP sites (`ibz_invmod`/`ibz_mod` at `pike_compressed.c:861–875`), which are already documented separately in `kem-31/constant_time.md` (bundling full GMP replacement would raise the remediation burden to Moderate/Medium). Scoped to the non-GMP decapsulation sites above — each removable via existing `fp_select`/`fp2_select` masks, fixed-bound limb copying, barrier-protected `fp_sqrt` selection, and deleting the four-line `fp_inv` zero check, with no KAT change — and with no timing channel or key recovery demonstrated, this finding is rated Low.

Fix: Remove the `is_zero_montgomery` early return from Optimized `fp_inv` in `NGCC_1`, `NGCC_2`, and `NGCC_3`; add an optimization barrier around the `fp_sqrt` sign mask; replace secret-dependent branches in `fp2_dlog_2e_rec` (computing the `fp2_mul` unconditionally and selecting with a mask), `translate`, `theta_isogenies.c`, and `ec.c` using constant-time `fp_select`/`fp2_select`; and copy fixed limb bounds in `ibz_to_digits`.

### Reproducing

```sh
sh kem-31/reproduce_dec_nongmp_branches.sh
```

The standalone witness executes a faster representative subset than the separate full-matrix audit runs above: it verifies byte-identity of the shared non-GMP files (and `PIKE_PROFILE`-only differences in `theta_isogenies.c`) across all six Reference and Optimized `NGCC-1/2/3` trees, checks Optimized `fp_inv` zero-checks at all three levels versus Reference branchless `modinv`, disassembles Optimized `fp_inv` (`NGCC-1/2/3`) and `NGCC-1` `fp_sqrt` under `$CC -O3` (default `gcc`) and optional Clang `-O3` (when available), and runs Valgrind Memcheck on `NGCC-1` `decrypt()` built with `$CC -O2` (Reference `-O2`, plus Optimized `-O2 -mbmi2 -madx` when the CPU supports BMI2/ADX) against `0/0` untainted controls. The shipped CMake `-O3 -funroll-loops` and Clang `-O3` Valgrind runs above were established in separate full-matrix audit runs rather than re-executed by this script. It needs `gcc` (or `$CC`), `objdump`, GMP, and `valgrind` (with `<valgrind/memcheck.h>`), and takes about 16 seconds.

## kem-31-14: Decapsulation reaches unconditional success after `Isogeny22Chain` failure, exposing tested assertion-build reaction behavior and uninitialized stack state under `-DNDEBUG`

Severity: Medium
Status: Confirmed
Layer: Implementation
Affected: QIMEN-PIKE Reference and Optimized source for NGCC-1/2/3 (`pike_compressed.c:837,968,1029` and `theta_isogenies.c:1393–1396,1641–1642` Reference / `:1405–1408,1655–1656` Optimized); runtime confirmation is limited to Reference NGCC-1 with GCC assertion-enabled `-O2` and direct `-O3 -funroll-loops -DNDEBUG` builds. Optimized and NGCC-2/3 runtime behavior was not tested
Discovery: Non-trivial
Exploitation: In the tested assertion-enabled Reference NGCC-1 build, chosen ciphertexts produce `SIGABRT` versus `rc = -1` before FO re-encryption, giving a local reaction oracle. No secret-ratio recovery, isogeny recovery, full-key recovery, or below-target attack is established. In the tested direct `-DNDEBUG` Reference build, the selected invalid probes returned `-1`, but failure can leave `hd_isog.last_step` unwritten and subsequent behavior is undefined and compiler/platform-dependent; no universal Release-build return or oracle-closure claim is made
Credit: Bhabani Sankar Das ([@007bsd](https://github.com/007bsd)), with AI assistance
Date: 2026-12-30
Original source: [GitHub issue #541](https://github.com/ngcc-dev/ngcc-harness/issues/541)

Algorithm 15 wraps decryption in `try/catch`. The effective implementation defect is in the chain/decrypt path, not the outer wrapper: `KEM_AlgorithmInstance.c:227–235` already checks `1 != decrypt(...) || m_len != PIKE_SS_BYTES` and takes the fallback path, while `theta_chain_comput_strategy` returns `void` (`src/hd/ref/include/hd.h:283–290`). `decrypt()` declares stack-uninitialized `theta_chain_t hd_isog` (`pike_compressed.c:837`), calls the void chain function at `:968`, and returns `1` unconditionally at `:1029`. Thus a chain failure is not propagated to the wrapper's existing check.

In assertion-enabled builds, `assert(is_split)` (`theta_isogenies.c:1641–1642` Reference / `:1655–1656` Optimized) can abort before that check. The registered witness builds only Reference NGCC-1 and confirms honest `rc = 0`, a payload bit-flip `rc = -1`, `SIGABRT` on a selected non-splitting input, and one split versus one abort among two mod-4 Kani probes. These tests confirm reaction behavior in that build. They do not decode the secret key, compare against ground-truth `alpha`/`beta`, recover a ratio, reconstruct an isogeny, or implement the previously claimed 283-query recovery; all ratio/`phi`/prime-`D`/DLP and below-target recovery claims are withdrawn.

With `-DNDEBUG`, the assertion is compiled out. If `splitting_comput` fails, its conditional write (`theta_isogenies.c:1393–1396` Reference / `:1405–1408` Optimized) can leave `hd_isog.last_step` unwritten, so later decryption/re-encryption operates on undefined stack state. The tested direct Reference NGCC-1 `-O3 -funroll-loops -DNDEBUG` build returned `-1` on the selected probes, but that is not guaranteed for Optimized, NGCC-2/3, other compilers, or platforms. When Valgrind is available, the witness checks an honest control and requires an `uninitialised` diagnostic on the non-splitting input; it does not establish the exact `last_step` origin or propagation into FO `encrypt()`, and it prints that limitation explicitly.

`Medium / Confirmed / Implementation` is limited to the source defect and tested reaction/undefined-behavior scope: a stable reaction oracle without completed recovery, plus failure to propagate an error safely. No High or Critical recovery claim remains.

Fix: Return a failure status from the splitting/chain path and propagate it through `decrypt()` so the wrapper's existing fallback handles it; do not evaluate `last_step` after failure. Zero-initializing `hd_isog` is useful defense in depth but is not a substitute for error propagation. No additional wrapper-propagation change is required.

### Reproducing

```sh
sh kem-31/reproduce_split_assert_ratio_oracle.sh
```

The witness audits Reference/Optimized source and both Release README instructions, then builds only Reference NGCC-1 with assertion-enabled `-O2` and direct `-O3 -funroll-loops -DNDEBUG` flags. It checks the honest control, selected abort/return probes, and two mod-4 reaction probes. Valgrind is optional; its output is reported only as an `uninitialised` diagnostic, not proof of exact origin or FO propagation. The script makes no ratio-recovery, full-key-recovery, Optimized-runtime, NGCC-2/3-runtime, or universal Release-behavior claim.

## kem-31-15: Decapsulation returns -1 (`NGCC_KEM_DECAPS_FAIL`) instead of 0 on both implicit-rejection paths

Severity: Low
Status: Confirmed
Layer: Implementation
Affected: QIMEN-PIKE NGCC-1, NGCC-2 and NGCC-3, Reference (`Implementations/Implementations`) and Optimized (`Implementations/Optimized_Implementation`) implementations (byte-identical `src/ngcc/common/KEM_AlgorithmInstance.c`)
Discovery: Trivial
Exploitation: Ciphertext-validity oracle via the public `kem_dec()` return value (`-1` on implicit rejection versus `0` on valid ciphertexts); no standalone IND-CCA break demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University
Date: 2026-12-31
Original source: [GitHub issue #552](https://github.com/ngcc-dev/ngcc-harness/issues/552)

QIMEN-PIKE specifies Fujisaki–Okamoto implicit rejection in `Decaps`: when either decryption fails (`catch`) or re-encryption comparison `ct = ct'` fails (`else`), Algorithm 15 (`kem-31-spec.pdf` §3.3.2, physical p. 39 / printed p. 36; Chapter 9, pp. 70–71) outputs the deterministic pseudorandom fallback shared secret $K \leftarrow \mathsf{KDF}(z \Vert \mathsf{H}_{\mathsf{ct}}(\mathsf{ct}))$ without returning an explicit failure symbol.

Source audit across all six Reference and Optimized builds (`NGCC-1`, `NGCC-2`, `NGCC-3`) shows that `kem_dec()` in the byte-identical shared wrapper `src/ngcc/common/KEM_AlgorithmInstance.c` (`#define NGCC_KEM_DECAPS_FAIL -1` at `:27`) derives the 32-, 48-, or 64-byte fallback shared secret from `dummy_m` into `ss` (`derive_ss_from_m_and_ct(ss, dummy_m, &ct_obj)`) and writes `*ss_len_bytes = PIKE_SS_BYTES`, but then returns `NGCC_KEM_DECAPS_FAIL` (`-1`) instead of `NGCC_KEM_SUCCESS` (`0`) on both implicit-rejection paths: `:227–235` (`1 != decrypt(m, &m_len, &ct_obj, &sk_obj) || m_len != PIKE_SS_BYTES`, return at `:234`) and `:260–265` (`!is_valid` after `compare_ct_for_kdf()`, return at `:265`). As in `kem-29-5` (and `kem-03-7`, `kem-16-4`, `kem-26-11`), returning `-1` exposes a direct API-level ciphertext-validity bit to any caller or protocol wrapper that branches on or logs nonzero `kem_dec()` return codes, converting implicit rejection into explicit rejection (indistinguishable from `-1` length/parameter errors and without distinguishing internal `decrypt()` failure from FO re-encryption mismatch).

In live `NGCC-1` runs across both Reference (`-O2`) and Optimized (`-O3 -DNDEBUG -mbmi2 -madx`), honest `kem_dec(sk, ct)` returned `0` with `*ss_len_bytes = 32` and `ss == ss_enc`, whereas both a 1-bit payload mutation (`ct[601] ^= 0x01`, reaching `:265` via real `decrypt()`) and a forced `decrypt() != 1` return (`:234` via `--wrap=decrypt`) wrote the identical 32-byte deterministic non-zero fallback `ss` (`1df3fd7f...`) and set `*ss_len_bytes = 32` yet returned `-1`. A patched control replacing `:234` and `:265` with `return NGCC_KEM_SUCCESS;` returned `0` on both paths with byte-identical fallback `ss`. These runtime results are limited to NGCC-1 Reference and Optimized builds; NGCC-2 and NGCC-3 are covered by the shared-source audit, not by an all-six runtime campaign.

Fix: Return `NGCC_KEM_SUCCESS` (`0`) after populating `ss` from `dummy_m` and setting `*ss_len_bytes = PIKE_SS_BYTES` at `src/ngcc/common/KEM_AlgorithmInstance.c:234` and `:265` in both Reference and Optimized trees, reserving nonzero error returns for invalid pointers, malformed lengths, or internal hash/allocation errors.

### Reproducing

```sh
sh kem-31/reproduce_kem_dec_implicit_reject_rc.sh
```

The witness verifies byte-identity and lines `:27, :234, :265` of `KEM_AlgorithmInstance.c` across Reference and Optimized (and `kem-31-spec.md` when present), compiles Reference `NGCC-1` (`-O2`), Optimized `NGCC-1` (`-O3 -DNDEBUG -mbmi2 -madx` when BMI2/ADX are available), and a patched Reference control in a temporary directory, and verifies `rc = 0` on honest `ct` versus `rc = -1` with matching 32-byte deterministic fallback `ss` across both `:265` and `:234` (`rc = 0` in the patched control) in about 2.5 seconds.

## kem-31-16: Decapsulation passes long-term secret-key scalars to variable-time GMP ibz_invmod and ibz_mod on every call

Severity: Medium
Status: Confirmed
Layer: Side-channel
Affected: QIMEN-PIKE NGCC-1, NGCC-2 and NGCC-3; two shared implementation roots (`Implementations/Implementations` and `Implementations/Optimized_Implementation`) covering six Reference/Optimized × level configurations by source (byte-identical `pike_compressed.c`, `intbig.c`, and `KEM_AlgorithmInstance.c`; the registered disassembly and Valgrind witness executes `NGCC-1`)
Discovery: Trivial
Exploitation: Local branch, limb-count, and variable-step Lehmer/binary-extended-GCD execution trace on long-term static secret scalars `sk->{deg, alpha, beta, iota}` at the start of every `kem_dec` call prior to FO validation (2,361 GCC `-O2` and 2,360 Clang `-O2` Valgrind Memcheck errors across 347/345 contexts in the `NGCC-1` `decrypt:856–875` GMP preamble); no physical timing channel or key recovery demonstrated
Credit: Kr0emer and Chen Peng (陈鹏), Hangzhou Institute of Technology, Xidian University; initial constant-time review note by Markku-Juhani O. Saarinen <markku-juhani.saarinen@tuni.fi>, with AI assistance
Date: 2027-01-01
Original source: [GitHub issue #619](https://github.com/ngcc-dev/ngcc-harness/issues/619)

Distinct from `kem-31-5` (`lucas_sequence`), `kem-31-11` (one-shot `kem_keygen` GMP, Medium), `kem-31-12` (`ibz_sqrt_mod_2e`), and `kem-31-13` (non-GMP `decrypt()` branches, Low), the two shared roots contain byte-identical `src/pike/ref/pikex_compressed/pike_compressed.c`, `src/intbig/ref/generic/intbig.c`, and `src/ngcc/common/KEM_AlgorithmInstance.c` across all six Reference/Optimized × `NGCC-{1,2,3}` configurations. Unconditionally at the start of every `kem_dec` (`KEM_AlgorithmInstance.c:227` → `decrypt()` at `pike_compressed.c:856–875`, prior to Fujisaki–Okamoto validation at `:245`), `decrypt()` loads the long-term static secret scalars `sk->{deg, alpha, beta, iota}` via `ibz_copy_digits` (`__gmpz_roinit_n`, normalizing top zero limbs), computes two modular inverses modulo `TORSION_PLUS_2POWER` (`2^162`, `2^260`, `2^514`) via `ibz_invmod` (`:862–863`), reduces products involving `deg * (A - deg) * iota` four times via `ibz_mod(&d, &d, &TORSION_D)` (`:867, 870, 872, 874`), and inverts `d` via `ibz_invmod(&d, &d, &TORSION_D)` (`:875`). In `intbig.c`, `ibz_mod` (`:317`) delegates directly to GMP `mpz_mod` and `ibz_invmod` (`:928`) delegates directly to GMP `mpz_invert` (variable-step Lehmer / binary extended GCD).

Disassembly of `NGCC-1` `decrypt()` under GCC 15.2 and Clang 21.1.8 (`-O2`, `-O3`) confirms all `3` `ibz_invmod` and `5` `ibz_mod` calls, and Valgrind 3.26.0 Memcheck on `NGCC-1` `decrypt()` (`:856–875` on a decoded `sk`, tainting only `sk.{deg, alpha, beta, iota}`) reports `2,361` errors (`347` contexts) under GCC `-O2` and `2,360` errors (`345` contexts) under Clang `-O2` hitting `__gmpz_invert` ← `ibz_invmod` versus `0` untainted (`9,196` errors / `747` contexts including `227` direct `__gmpz_invert` frames in separate full end-to-end `NGCC-1` `kem_dec` runs).

Inspection of `src/precomp/ref/NGCC_{1,2,3}/torsion_constants.c` shows that **`TORSION_D` is composite at `NGCC-1` (`180` bits, `2^(D-1) mod D != 1`) and `NGCC-3` (`831` bits = `13` 64-bit limbs, `2^(D-1) mod D != 1`)** (`283`-bit probable prime at `NGCC-2`). Consequently, Fermat inversion `a^(D-2) mod D` cannot be used, and QIMEN-PIKE ships no constant-time multi-limb modular backend: repairing `decrypt()` in place requires a fixed-iteration multi-limb composite Bernstein–Yang `divsteps` inverter (plus constant-time Barrett/Montgomery reduction modulo `TORSION_D` and bitwise Newton/Hensel inversion modulo `2^a`), while precomputing `(deg_alpha_inv, deg_beta_inv, d)` during key generation alters the serialized `sk` format and still requires constant-time inversion in `keygen`. Consistent with `kem-31-11` and the explicit GMP remediation-burden carve-out in `kem-31-13`, severity is Medium (upgraded from the reporter's Low).

Fix: Replace the GMP `ibz_copy_digits`, `ibz_mod`, and `ibz_invmod` calls in `decrypt()` (`pike_compressed.c:856–875`) with fixed-width constant-time multi-limb arithmetic: bitwise Newton/Hensel inversion modulo `TORSION_PLUS_2POWER` (`2^a`), constant-time Barrett/Montgomery reduction modulo `TORSION_D`, and fixed-iteration composite Bernstein–Yang `divsteps` inversion modulo `TORSION_D`.

### Reproducing

```sh
sh kem-31/reproduce_decrypt_gmp_invmod_sidechannel.sh
```

The standalone witness verifies byte-identity of the shared `pike_compressed.c`, `intbig.c`, and `KEM_AlgorithmInstance.c` files and checks `TORSION_D` bit-lengths and compositeness in both roots across all six Reference/Optimized × `NGCC-{1,2,3}` configurations, checks GCC and Clang (`-O2`, `-O3`) disassembly of `NGCC-1` `decrypt()`, and runs Valgrind Memcheck on the live `NGCC-1` `decrypt:856–875` GMP preamble under GCC and Clang `-O2` against untainted controls (~8.7 seconds).
